package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// FindingActivityRef binds a quoted observation to an existing task-owned
// tool result or operator message. It never accepts agent-authored source text.
type FindingActivityRef struct {
	ActivityID int64  `json:"activity_id"`
	Kind       string `json:"kind"`
	Quote      string `json:"quote"`
}

// FindingActivityEvidence preserves the source identity and matched quote in
// the finding node. Source matching does not establish vulnerability validity.
type FindingActivityEvidence struct {
	CalculatorRecord *AIVSSCalculatorRecord `json:"calculator_record,omitempty"`
	FindingActivityRef
	Tool            string    `json:"tool,omitempty"`
	Worker          string    `json:"worker"`
	SourceCreatedAt time.Time `json:"source_created_at"`
	SourceSHA256    string    `json:"source_sha256"`
	Status          string    `json:"status"`
}

func ValidateFindingActivityRefs(refs []FindingActivityRef) error {
	seen := map[int64]bool{}
	for _, ref := range refs {
		if ref.ActivityID <= 0 || seen[ref.ActivityID] {
			return fmt.Errorf("activity_refs requires unique positive activity IDs")
		}
		seen[ref.ActivityID] = true
		if ref.Kind != "tool_output" && ref.Kind != "operator_input" {
			return fmt.Errorf("activity_refs kind must be tool_output or operator_input")
		}
		quote := strings.Join(strings.Fields(ref.Quote), " ")
		if quote == "" || strings.ContainsRune(ref.Quote, '\x00') {
			return fmt.Errorf("activity_refs quote must be nonempty without NUL")
		}
	}
	return nil
}

func matchActivityQuote(ref FindingActivityRef, summary, detail string) error {
	quote := strings.Join(strings.Fields(ref.Quote), " ")
	// Match within one field so a quote cannot be invented across a field boundary.
	if strings.Contains(strings.Join(strings.Fields(summary), " "), quote) || strings.Contains(strings.Join(strings.Fields(detail), " "), quote) {
		return nil
	}
	return fmt.Errorf("activity %d does not contain the supplied quote", ref.ActivityID)
}

func snapshotFindingActivities(ctx context.Context, tx *sql.Tx, in RecordFindingInput) ([]FindingActivityEvidence, error) {
	if err := ValidateFindingActivityRefs(in.ActivityRefs); err != nil {
		return nil, err
	}
	snapshots := make([]FindingActivityEvidence, 0, len(in.ActivityRefs))
	for _, ref := range in.ActivityRefs {
		sourceFilter := authoritativeToolResultFilter
		if ref.Kind == "operator_input" {
			sourceFilter = "worker='user' AND kind='user'"
		}
		var summary, detail, tool, worker string
		var created time.Time
		err := tx.QueryRowContext(ctx, `SELECT COALESCE(summary,''),COALESCE(detail,''),COALESCE(tool,''),COALESCE(worker,''),created_at
FROM activity WHERE exploration_id=$1 AND id=$2 AND (`+sourceFilter+`) FOR SHARE`, in.ExplorationID, ref.ActivityID).Scan(&summary, &detail, &tool, &worker, &created)
		if err == sql.ErrNoRows {
			return nil, fmt.Errorf("activity %d is unavailable or has incompatible task provenance", ref.ActivityID)
		}
		if err != nil {
			return nil, err
		}
		if err = matchActivityQuote(ref, summary, detail); err != nil {
			return nil, err
		}
		raw, err := json.Marshal([]string{summary, detail})
		if err != nil {
			return nil, err
		}
		digest := sha256.Sum256(raw)
		snapshots = append(snapshots, FindingActivityEvidence{FindingActivityRef: ref, CalculatorRecord: parseAIVSSRecord(tool, ref.Quote), Tool: tool, Worker: worker, SourceCreatedAt: created, SourceSHA256: hex.EncodeToString(digest[:]), Status: "source_matched"})
	}
	return snapshots, nil
}
