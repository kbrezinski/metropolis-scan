package sandbox

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"time"
)

const componentNmap = "nmap"

// Exit status of timeout(1) in the image entrypoint; any XML is then partial.
const nmapTimeoutExit = 124

// Nmap runs the distribution's stock binary in its own network namespace. The
// image installs an L2 egress allowlist before dropping NET_ADMIN. When the
// request names a workdir, only that task's workspace is mounted, read-write at
// /workspace. No keys, Docker socket or general-purpose worker processes enter
// this container.
func (b *DockerBackend) Nmap(ctx context.Context, taskID string, req NmapRequest) (out NmapResponse, err error) {
	if req.TimeoutSeconds == 0 {
		req.TimeoutSeconds = DefaultTimeoutMS / 1000
	}
	if _, _, err = nmapPlan(ctx, taskID, req, nil); err != nil {
		return out, err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(req.TimeoutSeconds+15)*time.Second)
	defer cancel()
	// Resolve a real bridge network, never Docker's host/container namespace
	// modes: NET_ADMIN must only ever change this disposable container's firewall.
	networkResp, err := b.dockerDo(ctx, http.MethodGet, "/networks/"+url.PathEscape(b.cfg.NmapNetwork), nil)
	if err != nil {
		return out, err
	}
	var network struct {
		ID     string
		Driver string
	}
	decodeErr := json.NewDecoder(networkResp.Body).Decode(&network)
	networkResp.Body.Close()
	if networkResp.StatusCode != http.StatusOK || decodeErr != nil || network.ID == "" || network.Driver != "bridge" {
		return out, fmt.Errorf("%w: native Nmap requires an existing Docker bridge network", ErrBadRequest)
	}
	b.mu.Lock()
	tc := b.tasks[taskID]
	if tc == nil {
		tc = &taskContainers{taskID: taskID}
		b.tasks[taskID] = tc
	}
	epoch := tc.mcpEpoch
	b.mu.Unlock()
	never, err := b.proxyNeverList(ctx, b.cfg.TaskNetPrefix+taskID, false)
	if err != nil {
		return out, err
	}
	plan, err := planNativeNmap(ctx, taskID, req, mustParsePrefixes(strings.Split(never, ",")))
	if err != nil {
		return out, err
	}
	policy, _ := json.Marshal(map[string]any{"allow4": plan.Allow4, "allow6": plan.Allow6, "deny4": plan.Deny4, "deny6": plan.Deny6})
	if len(policy)+len("ARTEX_NMAP_POLICY=") > MaxDenyEnvBytes {
		return out, fmt.Errorf("%w: scope policy exceeds host environment size", ErrBadRequest)
	}
	hostConfig := map[string]any{"NetworkMode": network.ID, "ReadonlyRootfs": true, "CapDrop": []string{"ALL"}, "CapAdd": []string{"NET_ADMIN", "NET_RAW", "SETUID", "SETGID", "SETPCAP"}, "SecurityOpt": []string{"no-new-privileges:true"}, "Memory": b.workerMemoryBytes(), "PidsLimit": 512, "Tmpfs": map[string]string{"/tmp": "rw,noexec,nosuid,size=512m"}, "ExtraHosts": plan.ExtraHosts}
	workdir := "/tmp"
	if req.Workdir != "" {
		workdir = path.Clean(req.Workdir)
		if workdir != "/workspace" && !strings.HasPrefix(workdir, "/workspace/") {
			return out, fmt.Errorf("%w: workdir must stay in /workspace", ErrBadRequest)
		}
		parent, e := os.OpenRoot(b.cfg.WorkspaceRoot)
		if e != nil {
			return out, e
		}
		defer parent.Close()
		fi, e := parent.Lstat(taskID)
		if e != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
			return out, fmt.Errorf("%w: task workspace is not a real directory", ErrBadRequest)
		}
		hostConfig["Binds"] = []string{b.hostTaskDir(ctx, taskID) + ":/workspace:rw"}
	}

	tc.cleanupMu.Lock()
	b.mu.Lock()
	current := b.tasks[taskID] == tc && tc.mcpEpoch == epoch
	b.mu.Unlock()
	if !current {
		tc.cleanupMu.Unlock()
		return out, ErrNotFound
	}
	var nonce [12]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		tc.cleanupMu.Unlock()
		return out, err
	}
	name := "artex-nmap-" + hex.EncodeToString(nonce[:])
	resp, err := b.dockerDo(ctx, http.MethodPost, "/containers/create?name="+name, map[string]any{
		"Image": b.cfg.NmapImage, "Cmd": plan.Argv, "WorkingDir": workdir,
		"Env":    []string{"ARTEX_NMAP_POLICY=" + string(policy), fmt.Sprintf("ARTEX_NMAP_TIMEOUT=%d", req.TimeoutSeconds), "ARTEX_NMAP_XML_PATH=" + plan.XMLPath, fmt.Sprintf("ARTEX_NMAP_MAX_OUTPUT=%d", MaxOutputBytes)},
		"Labels": map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: taskID, LabelComponent: componentNmap}, "HostConfig": hostConfig,
	})
	if err != nil {
		tc.cleanupMu.Unlock()
		return out, err
	}
	var created struct {
		ID string `json:"Id"`
	}
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		tc.cleanupMu.Unlock()
		return out, fmt.Errorf("create Nmap: HTTP %d: %s", resp.StatusCode, raw)
	}
	err = json.NewDecoder(resp.Body).Decode(&created)
	resp.Body.Close()
	if err != nil || created.ID == "" {
		tc.cleanupMu.Unlock()
		return out, fmt.Errorf("create Nmap: missing container ID: %v", err)
	}
	if tc.scanners == nil {
		tc.scanners = map[string]bool{}
	}
	tc.scanners[created.ID] = true
	// Start while holding the lifecycle lock: a concurrent task kill must remove
	// the registered container, never race with a later start that resurrects it.
	resp, err = b.dockerDo(ctx, http.MethodPost, "/containers/"+created.ID+"/start", nil)
	if resp != nil {
		if resp.StatusCode >= 300 {
			err = fmt.Errorf("start Nmap: HTTP %d", resp.StatusCode)
		}
		resp.Body.Close()
	}
	tc.cleanupMu.Unlock()
	defer func() {
		tc.cleanupMu.Lock()
		defer tc.cleanupMu.Unlock()
		cctx, done := cleanupContext(ctx)
		defer done()
		cleanupErr := b.removeContainer(cctx, created.ID)
		if cleanupErr == nil {
			delete(tc.scanners, created.ID)
		}
		err = errors.Join(err, cleanupErr)
	}()
	if err != nil {
		return out, err
	}
	resp, err = b.dockerDo(ctx, http.MethodPost, "/containers/"+created.ID+"/wait?condition=not-running", nil)
	if err != nil {
		return out, err
	}
	var status struct {
		StatusCode int
		Error      *struct{ Message string }
	}
	if resp.StatusCode >= 300 {
		resp.Body.Close()
		return out, fmt.Errorf("wait Nmap: HTTP %d", resp.StatusCode)
	}
	err = json.NewDecoder(resp.Body).Decode(&status)
	resp.Body.Close()
	if err != nil {
		return out, err
	}
	if status.Error != nil {
		return out, fmt.Errorf("wait Nmap: %s", status.Error.Message)
	}
	out.ExitCode = status.StatusCode
	resp, err = b.dockerDo(ctx, http.MethodGet, "/containers/"+created.ID+"/logs?stdout=true&stderr=true", nil)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return out, fmt.Errorf("Nmap logs: HTTP %d", resp.StatusCode)
	}
	out.Stdout, out.Stderr, out.Truncated, err = demuxDockerStream(resp.Body, 3*MaxOutputBytes)
	if err != nil {
		return out, err
	}
	if plan.XMLPath == "-" {
		out.XML = out.Stdout
	} else if plan.XMLPath != "" && (out.ExitCode == 0 || out.ExitCode == nmapTimeoutExit) {
		const marker = "\n__ARTEX_NMAP_XML__:"
		if index := strings.LastIndex(out.Stdout, marker); index >= 0 {
			var record struct {
				Status string `json:"status"`
				Data   string `json:"data"`
			}
			if err = json.Unmarshal([]byte(strings.TrimSpace(out.Stdout[index+len(marker):])), &record); err != nil {
				return out, fmt.Errorf("read Nmap XML record: %w", err)
			}
			out.Stdout = out.Stdout[:index]
			if record.Status == "ok" {
				raw, e := base64.StdEncoding.DecodeString(record.Data)
				if e != nil {
					return out, e
				}
				out.XML = string(raw)
			}
			out.Truncated = out.Truncated || record.Status == "truncated"
		}
	}
	for _, stream := range []*string{&out.Stdout, &out.Stderr, &out.XML} {
		if len(*stream) > MaxOutputBytes {
			out.Truncated = true
			*stream = (*stream)[:MaxOutputBytes]
		}
	}
	return out, nil

}

// Caller holds cleanupMu; failed removals remain tracked for retry.
func (b *DockerBackend) removeScanners(ctx context.Context, tc *taskContainers) error {
	cctx, cancel := cleanupContext(ctx)
	defer cancel()
	var errs []error
	for id := range tc.scanners {
		if err := b.removeContainer(cctx, id); err != nil {
			errs = append(errs, err)
		} else {
			delete(tc.scanners, id)
		}
	}
	return errors.Join(errs...)
}
