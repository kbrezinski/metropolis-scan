package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

func TestTaskAssessmentProfileAPIAndGuardPG(t *testing.T) {
	t.Setenv("ARTEX_ASSESSMENT_PROFILES", "")
	s, _ := newRetestServer(t)
	task, err := s.m.pg.CreateTask("profile integration fixture", "offline assessment", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.m.pg.DeleteTask(task.ID) })
	taskID := task.ID
	now := time.Now().UTC()
	profile := db.TaskAssessmentProfile{Version: 1, State: "approved", AllowedTools: []string{"report_finding", "ExecuteExtraTool", "metropolis_aivss_assess"}, ValidFrom: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}
	put := func(p db.TaskAssessmentProfile) int {
		raw, _ := json.Marshal(p)
		req := httptest.NewRequest(http.MethodPut, "/", bytes.NewReader(raw))
		req.SetPathValue("id", strconv.FormatInt(taskID, 10))
		response := httptest.NewRecorder()
		s.taskAssessmentProfile(response, req)
		return response.Code
	}
	// Opting in globally does not restrict legacy tasks without a profile.
	t.Setenv("ARTEX_ASSESSMENT_PROFILES", "true")
	gateBefore := intercept.New(s.m.pg)
	legacyCtx := intercept.WithTargetScope(context.Background(), intercept.TargetScope{TaskID: strconv.FormatInt(taskID, 10)})
	if err = gateBefore.CheckAssessmentProfile(legacyCtx, "Bash", nil); err != nil {
		t.Fatal(err)
	}
	if status := put(profile); status != 200 {
		t.Fatalf("profile approval: %d", status)
	}
	gate := intercept.New(s.m.pg)
	ctx := intercept.WithTargetScope(context.Background(), intercept.TargetScope{TaskID: strconv.FormatInt(taskID, 10)})
	// Even an attached profile must not change existing calls without opt-in.
	for _, value := range []string{"", "false", "invalid"} {
		t.Setenv("ARTEX_ASSESSMENT_PROFILES", value)
		if err = gate.CheckAssessmentProfile(ctx, "Bash", nil); err != nil {
			t.Fatalf("default behavior changed (%q): %v", value, err)
		}
	}
	t.Setenv("ARTEX_ASSESSMENT_PROFILES", "true")
	if err = gate.CheckAssessmentProfile(ctx, "report_finding", nil); err != nil {
		t.Fatal(err)
	}
	if gate.CheckAssessmentProfile(ctx, "Bash", nil) == nil {
		t.Fatal("unlisted tool allowed")
	}
	if err = gate.CheckAssessmentProfile(ctx, "ExecuteExtraTool", []byte(`{"tool_name":"metropolis_aivss_assess","params":{}}`)); err != nil {
		t.Fatal(err)
	}
	if gate.CheckAssessmentProfile(ctx, "ExecuteExtraTool", []byte(`{"tool_name":"Bash","params":{}}`)) == nil {
		t.Fatal("wrapper bypassed inner restriction")
	}
	if status := put(profile); status != 409 {
		t.Fatalf("stale version: %d", status)
	}
	profile.Version = 2
	profile.State = "revoked"
	if status := put(profile); status != 200 {
		t.Fatalf("revocation: %d", status)
	}
	if gate.CheckAssessmentProfile(ctx, "report_finding", nil) == nil {
		t.Fatal("revocation did not reach guard")
	}
}
