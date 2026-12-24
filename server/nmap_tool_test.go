package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

type nmapToolClient struct {
	SandboxClient
	calls    int
	request  sandbox.NmapRequest
	response *sandbox.NmapResponse
}

func (c *nmapToolClient) Nmap(_ context.Context, _ string, r sandbox.NmapRequest) (sandbox.NmapResponse, error) {
	c.calls++
	c.request = r
	if c.response != nil {
		return *c.response, nil
	}
	return sandbox.NmapResponse{XML: "<nmaprun scanner=\"nmap\"/>"}, nil
}
func TestNmapToolWithoutProfileAndArtifactPG(t *testing.T) {
	s, _ := newRetestServer(t)
	task, err := s.m.pg.CreateTask("native Nmap tool test", "local test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.m.pg.DeleteTask(task.ID) })
	client := &nmapToolClient{}
	s.sandboxClient = client
	root := t.TempDir()
	work := filepath.Join(root, "intent")
	if err = os.Mkdir(work, 0755); err != nil {
		t.Fatal(err)
	}
	ctx := agent.WithSandboxRunInfo(context.Background(), agent.SandboxRunInfo{TaskID: strconv.FormatInt(task.ID, 10), TaskDir: root, ScopeCIDRs: []string{"192.168.210.10/32"}, DenyRules: []sandbox.DenyRule{{Kind: "exact_ip", Pattern: "192.168.210.11"}}})
	input := json.RawMessage(`{"targets":["192.168.210.10"],"ports":"22","scan":"syn","max_rate":10,"timeout_seconds":30}`)
	tool := s.toolNmapScan()
	tc := &actool.ToolContext{WorkingDir: work}
	call := func(input json.RawMessage) string {
		res, err := tool.Call(ctx, input, tc)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten()
	}
	got := call(input)
	var result struct {
		Path string `json:"path"`
	}
	if err = json.Unmarshal([]byte(got), &result); err != nil || result.Path == "" {
		t.Fatal(got)
	}
	raw, err := os.ReadFile(result.Path)
	if err != nil || string(raw) != "<nmaprun scanner=\"nmap\"/>" {
		t.Fatalf("XML %q: %v", raw, err)
	}
	if client.calls != 1 || len(client.request.ScopeCIDRs) != 1 || len(client.request.DenyRules) != 1 {
		t.Fatal("task scope/denies lost")
	}
	if got = call(json.RawMessage(`{"targets":["192.168.210.10"],"scope_cidrs":["0.0.0.0/0"]}`)); !strings.Contains(got, "invalid nmap options") {
		t.Fatal(got)
	}
	// A stale/unavailable scope must still fail before runner dispatch.
	blockedCtx := agent.WithSandboxRunInfo(context.Background(), agent.SandboxRunInfo{TaskID: strconv.FormatInt(task.ID, 10), TaskDir: root, RefreshScope: func(context.Context) ([]string, []string, error) { return nil, nil, os.ErrPermission }})
	res, err := tool.Call(blockedCtx, input, tc)
	if err != nil || !res.IsError || client.calls != 1 {
		t.Fatalf("unavailable scope reached runner: %v / %s", err, res.Flatten())
	}
}

func TestNmapToolOptionalProfileGuardPG(t *testing.T) {
	s, _ := newRetestServer(t)
	task, err := s.m.pg.CreateTask("optional Nmap profile", "local test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.m.pg.DeleteTask(task.ID) })
	client := &nmapToolClient{}
	s.sandboxClient = client
	root := t.TempDir()
	ctx := agent.WithSandboxRunInfo(context.Background(), agent.SandboxRunInfo{TaskID: strconv.FormatInt(task.ID, 10), TaskDir: root, ScopeCIDRs: []string{"192.168.210.10/32"}})
	ctx = intercept.WithTargetScope(ctx, intercept.TargetScope{TaskID: strconv.FormatInt(task.ID, 10)})
	gate := guard.NewTargetOnly(intercept.New(s.m.pg))
	input := json.RawMessage(`{"targets":["192.168.210.10"],"ports":"22","scan":"syn","max_rate":10,"timeout_seconds":30}`)
	call := func() bool {
		block, _, _ := gate.Hooks().PreToolUse(ctx, "nmap_scan", input)
		if block {
			return false
		}
		res, err := s.toolNmapScan().Call(ctx, input, &actool.ToolContext{WorkingDir: root})
		if err != nil || res.IsError {
			t.Fatalf("Nmap call: %v / %s", err, res.Flatten())
		}
		return true
	}
	t.Setenv("ARTEX_ASSESSMENT_PROFILES", "true")
	if !call() {
		t.Fatal("no-profile task blocked with optional enforcement enabled")
	}
	now := time.Now().UTC()
	profile := db.TaskAssessmentProfile{Version: 1, State: "approved", AllowedTools: []string{"nmap_scan"}, ValidFrom: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}
	if err = s.m.pg.SaveTaskAssessmentProfile(ctx, task.ID, profile); err != nil {
		t.Fatal(err)
	}
	if !call() {
		t.Fatal("approved optional profile blocked Nmap")
	}
	profile.Version = 2
	profile.State = "revoked"
	if err = s.m.pg.SaveTaskAssessmentProfile(ctx, task.ID, profile); err != nil {
		t.Fatal(err)
	}
	if call() || client.calls != 2 {
		t.Fatal("opt-in revocation did not block before dispatch")
	}
	t.Setenv("ARTEX_ASSESSMENT_PROFILES", "false")
	if !call() || client.calls != 3 {
		t.Fatal("disabled optional profiles changed default Nmap behavior")
	}
}

func TestNmapExistingTargetApprovalGatePG(t *testing.T) {
	t.Setenv("ARTEX_ASSESSMENT_PROFILES", "false")
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	ctx := intercept.WithTargetScope(intercept.WithTaskContext(context.Background(), task.ID, "worker", nil), task.targetScope(0))
	input := []byte(`{"targets":["203.0.113.7"],"ports":"8080","scan":"syn","max_rate":10,"timeout_seconds":30}`)
	check := func() (bool, string) {
		block, msg, _ := task.Guard.Hooks().PreToolUse(ctx, "nmap_scan", input)
		return block, msg
	}
	if block, msg := check(); block {
		t.Fatalf("default gate behavior changed: %s", msg)
	}
	if code, _ := g.do(t, "PATCH", "/api/tasks/"+task.ID, `{"target_gate":true}`); code != 200 {
		t.Fatal(code)
	}
	if block, msg := check(); !block || !strings.Contains(msg, "TARGET_APPROVAL_PENDING") {
		t.Fatalf("unapproved Nmap target: block=%v %s", block, msg)
	}
	var pendingID int64
	if err := g.m.pg.QueryRow(`SELECT id FROM intercept_pending WHERE task_id=$1 AND decision_source='target' AND status='pending' ORDER BY id DESC LIMIT 1`, task.ID).Scan(&pendingID); err != nil {
		t.Fatal(err)
	}
	if code, _ := g.do(t, "POST", fmt.Sprintf("/api/intercept/pending/%d/decide", pendingID), `{"decision":"allowed"}`); code != 200 {
		t.Fatal(code)
	}
	if block, msg := check(); block {
		t.Fatalf("approved Nmap target blocked: %s", msg)
	}
	// Native argv/NSE use the same gate even without the convenience targets field.
	input = []byte(`{"args":["-n","--script","banner","-p","8080","198.51.100.7"]}`)
	if block, msg := check(); !block || !strings.Contains(msg, "TARGET_APPROVAL_PENDING") {
		t.Fatalf("native argv bypassed approval: %v %s", block, msg)
	}
	if err := g.m.pg.QueryRow(`SELECT id FROM intercept_pending WHERE task_id=$1 AND decision_source='target' AND status='pending' ORDER BY id DESC LIMIT 1`, task.ID).Scan(&pendingID); err != nil {
		t.Fatal(err)
	}
	if code, _ := g.do(t, "POST", fmt.Sprintf("/api/intercept/pending/%d/decide", pendingID), `{"decision":"allowed"}`); code != 200 {
		t.Fatal(code)
	}
	if block, msg := check(); block {
		t.Fatalf("native argv after approval: %s", msg)
	}
}

func TestNmapToolNativeInformationalOutput(t *testing.T) {
	t.Setenv("ARTEX_ASSESSMENT_PROFILES", "false")
	client := &nmapToolClient{response: &sandbox.NmapResponse{Stdout: "Nmap native help"}}
	s := &Server{sandboxClient: client}
	root := t.TempDir()
	ctx := agent.WithSandboxRunInfo(context.Background(), agent.SandboxRunInfo{TaskID: "1", TaskDir: root})
	res, err := s.toolNmapScan().Call(ctx, json.RawMessage(`{"args":["--help"]}`), &actool.ToolContext{WorkingDir: root})
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "Nmap native help") || client.calls != 1 {
		t.Fatalf("native output: %v / %s", err, res.Flatten())
	}
	if len(client.request.Args) != 1 || client.request.Args[0] != "--help" {
		t.Fatal("native args lost")
	}
}
