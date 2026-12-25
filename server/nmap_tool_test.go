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

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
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

func TestNmapExistingTargetApprovalGatePG(t *testing.T) {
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

func TestNmapToolTimeoutAndCoverage(t *testing.T) {
	for _, timeout := range []int{0, 30} {
		client := &nmapToolClient{response: &sandbox.NmapResponse{ExitCode: 124}}
		server := &Server{sandboxClient: client}
		root := t.TempDir()
		ctx := agent.WithSandboxRunInfo(context.Background(), agent.SandboxRunInfo{TaskID: "1", TaskDir: root})
		args := json.RawMessage(fmt.Sprintf(`{"targets":["192.0.2.1"],"timeout_seconds":%d}`, timeout))
		res, err := server.toolNmapScan().Call(ctx, args, &actool.ToolContext{WorkingDir: root})
		expected := timeout
		if expected == 0 {
			expected = sandbox.DefaultTimeoutMS / 1000
		}
		if err != nil || !res.IsError || !strings.Contains(res.Flatten(), fmt.Sprintf("timeout after %d seconds", expected)) {
			t.Fatalf("%v / %s", err, res.Flatten())
		}
	}
	// A timed-out scan keeps its completed hosts, saved as an importable artifact.
	partial := `<nmaprun><host><status state="up" reason="echo-reply"/><address addr="192.0.2.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="502"><state state="open" reason="syn-ack"/></port></ports></host>`
	for _, tc := range []struct {
		xml   string
		files int
	}{{partial, 1}, {"<nmaprun>", 0}, {"", 0}} {
		root := t.TempDir()
		server := &Server{sandboxClient: &nmapToolClient{response: &sandbox.NmapResponse{ExitCode: 124, XML: tc.xml}}}
		ctx := agent.WithSandboxRunInfo(context.Background(), agent.SandboxRunInfo{TaskID: "1", TaskDir: root})
		res, err := server.toolNmapScan().Call(ctx, json.RawMessage(`{"targets":["192.0.2.1"]}`), &actool.ToolContext{WorkingDir: root})
		if err != nil || !res.IsError {
			t.Fatalf("%v / %s", err, res.Flatten())
		}
		files, _ := filepath.Glob(filepath.Join(root, "nmap-*.xml"))
		if len(files) != tc.files || strings.Contains(res.Flatten(), `"incomplete":true`) != (tc.files == 1) {
			t.Fatalf("xml %q: files=%v result=%s", tc.xml, files, res.Flatten())
		}
		if tc.files == 1 {
			if raw, err := os.ReadFile(files[0]); err != nil || string(raw) != partial {
				t.Fatalf("artifact %q: %v", raw, err)
			}
		}
	}
	client := &nmapToolClient{response: &sandbox.NmapResponse{XML: `<nmaprun><host timedout="true"><status state="up" reason="reset"/><address addr="192.0.2.1" addrtype="ipv4"/></host></nmaprun>`}}
	server := &Server{sandboxClient: client}
	root := t.TempDir()
	ctx := agent.WithSandboxRunInfo(context.Background(), agent.SandboxRunInfo{TaskID: "1", TaskDir: root})
	res, err := server.toolNmapScan().Call(ctx, json.RawMessage(`{"targets":["192.0.2.1"]}`), &actool.ToolContext{WorkingDir: root})
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), `"hosts_timed_out":1`) || !strings.Contains(res.Flatten(), `"incomplete":true`) {
		t.Fatalf("%v / %s", err, res.Flatten())
	}
}

func TestWorkerFactsUnbindMigrationPG(t *testing.T) {
	s, _ := newRetestServer(t)
	const bound, flag = "metropolis_worker_facts_binding_v1", "metropolis_worker_facts_unbind_v1"
	reset := func() {
		if _, err := s.m.pg.Exec(`DELETE FROM settings WHERE key IN ($1,$2)`, bound, flag); err != nil {
			t.Fatal(err)
		}
	}
	reset()
	t.Cleanup(func() { reset(); _ = s.m.pg.RemoveAgentFromTool("worker", "list_facts") })
	if err := s.m.pg.SeedTool("list_facts", "existing read tool", json.RawMessage(`{}`), json.RawMessage(`["planner"]`)); err != nil {
		t.Fatal(err)
	}
	bind := func() {
		if err := s.m.pg.AddAgentToToolBinding("worker", []string{"list_facts"}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want bool) {
		t.Helper()
		var got bool
		if err := s.m.pg.QueryRow(`SELECT agents @> '["worker"]'::jsonb FROM tools WHERE key='list_facts'`).Scan(&got); err != nil || got != want {
			t.Fatalf("worker bound=%v want=%v err=%v", got, want, err)
		}
	}
	// An operator's own binding, without the old migration, is kept.
	bind()
	s.seedWorkerFactsUnbind()
	check(true)
	// The old migration's binding is removed once; a later re-binding is kept.
	if err := s.m.pg.SetSetting(bound, "true"); err != nil {
		t.Fatal(err)
	}
	s.seedWorkerFactsUnbind()
	check(false)
	bind()
	s.seedWorkerFactsUnbind()
	check(true)
}

func TestToolDescriptionEditsSurviveRestartPG(t *testing.T) {
	s, _ := newRetestServer(t)
	// Startup seeds the built-in tools (wireTools) before the orchestration tools.
	for _, seed := range agent.BuiltinToolSeeds() {
		if seed.Key == "report_finding" {
			schema, _ := json.Marshal(seed.Schema)
			agents, _ := json.Marshal(seed.Agents)
			if err := s.m.pg.SeedTool(seed.Key, seed.Desc, schema, agents); err != nil {
				t.Fatal(err)
			}
		}
	}
	s.seedOrchestrationTools()
	keys := []string{"report_finding", "nmap_scan"}
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`DELETE FROM settings WHERE key='metropolis_tool_schema_refresh_v1'`)
		s.refreshMetropolisToolSchemas()
	})
	for _, key := range keys {
		res, err := s.m.pg.Exec(`UPDATE tools SET description='operator edit', schema='{"operator":true}' WHERE key=$1`, key)
		if err != nil {
			t.Fatal(err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			t.Fatalf("%s is not seeded", key)
		}
	}
	s.seedOrchestrationTools()
	for _, key := range keys {
		var desc string
		var kept bool
		if err := s.m.pg.QueryRow(`SELECT description, schema ? 'operator' FROM tools WHERE key=$1`, key).Scan(&desc, &kept); err != nil || desc != "operator edit" || !kept {
			t.Fatalf("%s edit lost on restart: %q %v %v", key, desc, kept, err)
		}
	}
}
