package db

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestAssessmentProfileAuthorization(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	profile := TaskAssessmentProfile{Version: 1, State: "approved", AllowedTools: []string{"report_finding", "metropolis_configuration_import"}, ApprovedAt: now.Add(-time.Hour), ValidFrom: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}
	if err := profile.Authorize("report_finding", now); err != nil {
		t.Fatal(err)
	}
	if profile.Authorize("Bash", now) == nil {
		t.Fatal("unlisted tool allowed")
	}
	if profile.Authorize("report_finding", profile.ExpiresAt) == nil {
		t.Fatal("expiry boundary allowed")
	}
	if profile.Authorize("report_finding", profile.ValidFrom.Add(-time.Nanosecond)) == nil {
		t.Fatal("early execution allowed")
	}
	profile.State = "revoked"
	if profile.Authorize("report_finding", now) == nil {
		t.Fatal("revoked profile allowed")
	}
}

func TestAssessmentProfileRejectsInvalidApproval(t *testing.T) {
	now := time.Now()
	profile := TaskAssessmentProfile{Version: 1, State: "approved", AllowedTools: []string{"report_finding"}, ValidFrom: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour)}
	if profile.Authorize("report_finding", now) == nil {
		t.Fatal("unsigned approval allowed")
	}
	profile.ApprovedAt = now
	profile.AllowedTools = []string{"*"}
	if profile.Validate() == nil {
		t.Fatal("wildcard accepted")
	}
	profile.AllowedTools = []string{"report_finding", "report_finding"}
	if profile.Validate() == nil {
		t.Fatal("duplicate accepted")
	}
}

func TestAssessmentProfilePersistencePG(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("profile fixture", "offline assessment", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	now := time.Now().UTC()
	p := TaskAssessmentProfile{Version: 1, State: "approved", AllowedTools: []string{"report_finding"}, ValidFrom: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}
	if err = d.SaveTaskAssessmentProfile(context.Background(), task.ID, p); err != nil {
		t.Fatal(err)
	}
	saved, err := d.TaskAssessmentProfile(context.Background(), task.ID)
	if err != nil || saved == nil {
		t.Fatalf("profile read: %v", err)
	}
	if err = saved.Authorize("report_finding", time.Now()); err != nil {
		t.Fatal(err)
	}
	if d.SaveTaskAssessmentProfile(context.Background(), task.ID, p) == nil {
		t.Fatal("stale version accepted")
	}
	p.Version = 2
	p.State = "revoked"
	if err = d.SaveTaskAssessmentProfile(context.Background(), task.ID, p); err != nil {
		t.Fatal(err)
	}
	saved, err = d.TaskAssessmentProfile(context.Background(), task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if saved.Authorize("report_finding", time.Now()) == nil {
		t.Fatal("revocation not persisted")
	}
}

func TestAssessmentProfileAtomicTaskCreationPG(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	now := time.Now().UTC()
	p := TaskAssessmentProfile{Version: 1, State: "approved", AllowedTools: []string{"report_finding"}, ValidFrom: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}
	task, err := d.CreateTaskWithOptions("atomic profile fixture", "offline review", TaskCreateOptions{AssessmentProfile: &p})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	saved, err := d.TaskAssessmentProfile(context.Background(), task.ID)
	if err != nil || saved == nil {
		t.Fatalf("initial profile: %v", err)
	}
	if err = saved.Authorize("report_finding", time.Now()); err != nil {
		t.Fatal(err)
	}
	var approvals int
	if err = d.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id=$1 AND kind='assessment_profile'`, task.ExplorationID).Scan(&approvals); err != nil || approvals != 1 {
		t.Fatalf("approval audit: %d %v", approvals, err)
	}
	var beforeTasks, beforeExplorations, afterTasks, afterExplorations int
	if err = d.QueryRow(`SELECT count(*) FROM tasks`).Scan(&beforeTasks); err != nil {
		t.Fatal(err)
	}
	if err = d.QueryRow(`SELECT count(*) FROM explorations`).Scan(&beforeExplorations); err != nil {
		t.Fatal(err)
	}
	p.AllowedTools = []string{"*"}
	if _, err = d.CreateTaskWithOptions("invalid atomic profile", "offline review", TaskCreateOptions{AssessmentProfile: &p}); err == nil {
		t.Fatal("invalid profile created a task")
	}
	if err = d.QueryRow(`SELECT count(*) FROM tasks`).Scan(&afterTasks); err != nil {
		t.Fatal(err)
	}
	if err = d.QueryRow(`SELECT count(*) FROM explorations`).Scan(&afterExplorations); err != nil {
		t.Fatal(err)
	}
	if beforeTasks != afterTasks || beforeExplorations != afterExplorations {
		t.Fatal("invalid profile left task creation artifacts")
	}
}

func TestAssessmentProfileNoArbitraryToolCeiling(t *testing.T) {
	now := time.Now()
	p := TaskAssessmentProfile{Version: 1, State: "approved", ValidFrom: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}
	for i := 0; i < 300; i++ {
		p.AllowedTools = append(p.AllowedTools, fmt.Sprintf("tool_%d_%s", i, strings.Repeat("x", 129)))
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
}
