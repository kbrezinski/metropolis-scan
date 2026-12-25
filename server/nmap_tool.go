package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

func (s *Server) toolNmapScan() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "nmap_scan", Description: "Run stock Nmap within approved task scope. Accepts stock Nmap args, including NSE scripts, discovery, scan modes, timing and output options. Uses ARTEX's existing task scope and approval controls. Raw/OS probes can disrupt OT equipment: use only the approved scan modes and window. Returns an XML file path; reuse ingest_scan_output with format=nmap-xml to record assets and facts. The shell nmap command remains ARTEX's legacy proxy-only scanner.",
		Schema: objSchema(map[string]any{
			"args":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Native Nmap argv excluding executable; supports targets, NSE, -iL and output files. Relative paths use the task working directory."},
			"targets":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"ports":        strParam("Optional ports/ranges; omit for stock Nmap defaults"),
			"scan":         map[string]any{"type": "string", "enum": []string{"connect", "syn", "udp"}},
			"os_detection": map[string]any{"type": "boolean"}, "service_detection": map[string]any{"type": "boolean"},
			"max_rate":        map[string]any{"type": "integer", "minimum": 0},
			"timeout_seconds": map[string]any{"type": "integer", "minimum": 1, "maximum": sandbox.MaxTimeoutMS / 1000},
		}),
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			options := sandbox.NmapOptions{}
			dec := json.NewDecoder(bytes.NewReader(in))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&options); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid nmap options: %v", err)), nil
			}
			info, err := agent.CurrentSandboxRunInfo(ctx)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("%v", err)), nil
			}
			client, ok := s.sandboxClient.(interface {
				Nmap(context.Context, string, sandbox.NmapRequest) (sandbox.NmapResponse, error)
			})
			if !ok {
				return actool.Errorf("native Nmap runner is unavailable"), nil
			}
			if tc == nil || tc.WorkingDir == "" || info.TaskDir == "" {
				return actool.Errorf("task working directory required"), nil
			}
			rel, err := filepath.Rel(info.TaskDir, tc.WorkingDir)
			if err != nil || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return actool.Errorf("working directory outside task"), nil
			}
			root, err := os.OpenRoot(info.TaskDir)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("open task root: %v", err)), nil
			}
			defer root.Close()
			work, err := root.OpenRoot(rel)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("open working directory: %v", err)), nil
			}
			defer work.Close()
			result, err := client.Nmap(ctx, info.TaskID, sandbox.NmapRequest{NmapOptions: options, Workdir: "/workspace/" + filepath.ToSlash(rel), ScopeDomains: info.ScopeDomains, ScopeCIDRs: info.ScopeCIDRs, DenyRules: info.DenyRules})
			if err != nil {
				return actool.Errorf(fmt.Sprintf("native Nmap: %v", err)), nil
			}
			saveXML := func() (string, error) {
				var nonce [12]byte
				if _, err := rand.Read(nonce[:]); err != nil {
					return "", fmt.Errorf("artifact name: %w", err)
				}
				name := "nmap-" + hex.EncodeToString(nonce[:]) + ".xml"
				f, err := work.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
				if err != nil {
					return "", fmt.Errorf("create XML: %w", err)
				}
				_, writeErr := f.WriteString(result.XML)
				closeErr := f.Close()
				if writeErr != nil || closeErr != nil {
					_ = work.Remove(name)
					return "", fmt.Errorf("write XML: %v / %v", writeErr, closeErr)
				}
				return filepath.Join(tc.WorkingDir, name), nil
			}
			if result.ExitCode == 124 {
				timeout := options.TimeoutSeconds
				if timeout == 0 {
					timeout = sandbox.DefaultTimeoutMS / 1000
				}
				msg := fmt.Sprintf("native Nmap execution timeout after %d seconds; scan incomplete, no negative conclusions supported; review timing or divide work, without changing authorized scope", timeout)
				// Nmap writes a host only when its host group completes, so a partial
				// document may hold no host at all; it is then not worth importing.
				quality, qualityErr := agent.InspectNmapXML(strings.NewReader(result.XML))
				if qualityErr != nil {
					return actool.Errorf(msg + "; no completed host results were available to save"), nil
				}
				quality.Incomplete = true
				path, err := saveXML()
				if err != nil {
					return actool.Errorf(fmt.Sprintf("%s; partial results not saved: %v", msg, err)), nil
				}
				raw, _ := json.Marshal(map[string]any{"path": path, "format": "nmap-xml", "partial": true, "next": "ingest_scan_output", "scan_quality": quality})
				return actool.Errorf(msg + "; partial results saved, hosts missing from them are unknown: " + string(raw)), nil
			}
			if result.ExitCode != 0 || result.Truncated {
				return actool.Errorf(fmt.Sprintf("native Nmap failed (exit=%d, truncated=%v): %s", result.ExitCode, result.Truncated, result.Stderr)), nil
			}
			if result.XML == "" {
				return jsonResult(map[string]any{"stdout": result.Stdout, "stderr": result.Stderr, "exit_code": result.ExitCode})
			}
			quality, qualityErr := agent.InspectNmapXML(strings.NewReader(result.XML))
			if qualityErr != nil {
				return actool.Errorf("native Nmap returned invalid XML; scan incomplete"), nil
			}
			path, err := saveXML()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"path": path, "format": "nmap-xml", "bytes": len(result.XML), "stdout": result.Stdout, "stderr": result.Stderr, "exit_code": result.ExitCode, "next": "ingest_scan_output", "scan_quality": quality})
		},
	})
}
