package server

import (
	"encoding/json"
	"github.com/Autumn-27/artex/db"
	"testing"
)

func TestFindingDTOCarriesActivityEvidence(t *testing.T) {
	evidence := []db.FindingActivityEvidence{{FindingActivityRef: db.FindingActivityRef{ActivityID: 17, Kind: "tool_output", Quote: "forwarding disabled"}, Status: "source_matched"}}
	standalone := findingFromDB(&db.DBFinding{ID: 1, ActivityEvidence: evidence}, nil)
	if len(standalone.ActivityEvidence) != 1 || standalone.ActivityEvidence[0].ActivityID != 17 {
		t.Fatal("standalone evidence lost")
	}
	raw, _ := json.Marshal(map[string]any{"name": "test", "activity_evidence": evidence})
	task := findingDTO(&db.Node{ID: 1, Payload: raw})
	if len(task.ActivityEvidence) != 1 {
		t.Fatal("task evidence lost")
	}
	legacy := findingFromDB(&db.DBFinding{ID: 2}, nil)
	if len(legacy.ActivityEvidence) != 0 {
		t.Fatal("legacy finding changed")
	}
}
