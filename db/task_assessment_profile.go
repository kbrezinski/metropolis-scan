package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// TaskAssessmentProfile restricts named tools in addition to existing target,
// sandbox, approval and mutation controls. It is reloaded before each tool call.
type TaskAssessmentProfile struct {
	Version      int64     `json:"version"`
	State        string    `json:"state"`
	AllowedTools []string  `json:"allowed_tools"`
	ValidFrom    time.Time `json:"valid_from"`
	ExpiresAt    time.Time `json:"expires_at"`
	ApprovedAt   time.Time `json:"approved_at"`
}

func (p TaskAssessmentProfile) Validate() error {
	if p.Version <= 0 {
		return fmt.Errorf("profile version must be positive")
	}
	if p.State != "approved" && p.State != "revoked" {
		return fmt.Errorf("profile state must be approved or revoked")
	}
	if p.ValidFrom.IsZero() || !p.ExpiresAt.After(p.ValidFrom) {
		return fmt.Errorf("profile requires a finite valid time window")
	}
	if len(p.AllowedTools) == 0 {
		return fmt.Errorf("profile requires explicit tool names")
	}
	seen := map[string]bool{}
	for _, name := range p.AllowedTools {
		if name == "" || strings.TrimSpace(name) != name || strings.ContainsAny(name, "*?\x00\r\n") || seen[name] {
			return fmt.Errorf("invalid or duplicate profile tool name")
		}
		seen[name] = true
	}
	return nil
}

func (p TaskAssessmentProfile) Authorize(tool string, now time.Time) error {
	if err := p.Validate(); err != nil {
		return err
	}
	if p.ApprovedAt.IsZero() || p.ApprovedAt.After(now) || p.State != "approved" {
		return fmt.Errorf("assessment profile is not approved")
	}
	if now.Before(p.ValidFrom) || !now.Before(p.ExpiresAt) {
		return fmt.Errorf("assessment profile is outside its approved time window")
	}
	for _, allowed := range p.AllowedTools {
		if tool == allowed {
			return nil
		}
	}
	return fmt.Errorf("tool is outside the assessment profile")
}

func (d *DB) TaskAssessmentProfile(ctx context.Context, taskID int64) (*TaskAssessmentProfile, error) {
	var raw []byte
	err := d.QueryRowContext(ctx, `SELECT profile FROM task_assessment_profiles WHERE task_id=$1`, taskID).Scan(&raw)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var p TaskAssessmentProfile
	if err = json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

func (d *DB) SaveTaskAssessmentProfile(ctx context.Context, taskID int64, p TaskAssessmentProfile) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = saveTaskAssessmentProfileTx(ctx, tx, taskID, p); err != nil {
		return err
	}
	return tx.Commit()
}

// Shared by task creation and later approvals so authorization and audit commit together.
func saveTaskAssessmentProfileTx(ctx context.Context, tx *sql.Tx, taskID int64, p TaskAssessmentProfile) error {
	if err := p.Validate(); err != nil {
		return err
	}
	var err error
	var id int64
	if err = tx.QueryRowContext(ctx, `SELECT id FROM tasks WHERE id=$1 FOR UPDATE`, taskID).Scan(&id); err != nil {
		return err
	}
	var previous int64
	err = tx.QueryRowContext(ctx, `SELECT version FROM task_assessment_profiles WHERE task_id=$1`, taskID).Scan(&previous)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	if p.Version <= previous {
		return fmt.Errorf("profile version must increase")
	}
	p.ApprovedAt = time.Now().UTC()
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO task_assessment_profiles(task_id,version,profile) VALUES($1,$2,$3)
ON CONFLICT(task_id) DO UPDATE SET version=EXCLUDED.version,profile=EXCLUDED.profile,updated_at=now()`, taskID, p.Version, string(raw))
	if err != nil {
		return err
	}
	// Approval/revocation is recorded with the same transaction as the profile.
	_, err = tx.ExecContext(ctx, `INSERT INTO activity(exploration_id,worker,kind,summary,metadata)
SELECT exploration_id,'user','assessment_profile',$2,$3::jsonb FROM tasks WHERE id=$1`, taskID, "Assessment profile "+p.State, string(raw))
	if err != nil {
		return err
	}
	return nil
}
