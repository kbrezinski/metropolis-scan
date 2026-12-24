package db

import (
	"context"
	"strings"
	"testing"
)

func TestFindingActivityReferenceValidation(t *testing.T) {
	valid := FindingActivityRef{ActivityID: 1, Kind: "tool_output", Quote: "forwarding disabled"}
	if err := ValidateFindingActivityRefs([]FindingActivityRef{valid}); err != nil {
		t.Fatal(err)
	}
	if err := ValidateFindingActivityRefs(nil); err != nil {
		t.Fatal(err)
	}
	// No reference-count or arbitrary quote-length ceiling.
	refs := make([]FindingActivityRef, 25)
	for i := range refs {
		refs[i] = FindingActivityRef{ActivityID: int64(i + 1), Kind: "tool_output", Quote: strings.Repeat("x", 8192)}
	}
	if err := ValidateFindingActivityRefs(refs); err != nil {
		t.Fatal(err)
	}
	if err := ValidateFindingActivityRefs([]FindingActivityRef{{ActivityID: 1, Kind: "tool_output", Quote: "x"}}); err != nil {
		t.Fatal(err)
	}
	cases := [][]FindingActivityRef{
		{{ActivityID: 0, Kind: "tool_output", Quote: "forwarding disabled"}},
		{{ActivityID: 1, Kind: "thinking", Quote: "forwarding disabled"}},
		{{ActivityID: 1, Kind: "tool_output", Quote: "   "}},
		{valid, valid},
		{{ActivityID: 1, Kind: "tool_output", Quote: "invalid\x00quote"}},
	}
	for i, refs := range cases {
		if ValidateFindingActivityRefs(refs) == nil {
			t.Errorf("invalid references accepted: %d", i)
		}
	}
}

func TestFindingActivityQuoteMatching(t *testing.T) {
	ref := FindingActivityRef{ActivityID: 1, Kind: "tool_output", Quote: "forwarding disabled"}
	if err := matchActivityQuote(ref, "", "forwarding\n disabled"); err != nil {
		t.Fatal(err)
	}
	if matchActivityQuote(ref, "forwarding", "disabled") == nil {
		t.Fatal("quote matched across fields")
	}
	if matchActivityQuote(ref, "Forwarding disabled", "") == nil {
		t.Fatal("quote matching lost case sensitivity")
	}
}

func TestFindingActivityTaskProvenancePG(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("activity evidence fixture", "configuration review", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	es := d.Exploration(task.ExplorationID)
	id, err := es.AppendActivity(Activity{Worker: "collector", Kind: "tool_result", Tool: "configuration_import", Detail: "forwarding disabled"})
	if err != nil {
		t.Fatal(err)
	}
	ref := FindingActivityRef{ActivityID: id, Kind: "tool_output", Quote: "forwarding disabled"}
	input := RecordFindingInput{TaskID: task.ID, Name: "Log forwarding disabled", Severity: "medium", Worker: "reviewer", ActivityRefs: []FindingActivityRef{ref}}
	finding, err := es.RecordFinding(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if len(finding.ActivityEvidence) != 1 || finding.ActivityEvidence[0].Status != "source_matched" || len(finding.ActivityEvidence[0].SourceSHA256) != 64 {
		t.Fatalf("snapshot: %+v", finding.ActivityEvidence)
	}
	node, err := es.GetNode(finding.NodeID)
	if err != nil || node == nil || !strings.Contains(string(node.Payload), "activity_evidence") {
		t.Fatalf("persisted evidence missing: %v", err)
	}
	other, err := d.CreateTask("other fixture", "separate", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(other.ID)
	input.TaskID = other.ID
	if _, err = d.Exploration(other.ExplorationID).RecordFinding(context.Background(), input); err == nil {
		t.Fatal("cross-task activity accepted")
	}
	ref.Kind = "operator_input"
	input.TaskID = task.ID
	input.ActivityRefs = []FindingActivityRef{ref}
	if _, err = es.RecordFinding(context.Background(), input); err == nil {
		t.Fatal("tool output accepted as operator message")
	}
}

func TestFindingActivityManyReferencesPG(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("many evidence references", "offline test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { d.DeleteFindingsByTask(task.ID); d.DeleteTask(task.ID) }()
	es := d.Exploration(task.ExplorationID)
	refs := make([]FindingActivityRef, 25)
	for i := range refs {
		quote := strings.Repeat("evidence ", 1024)
		id, err := es.AppendActivity(Activity{Worker: "collector", Kind: "tool_result", Tool: "configuration_import", Detail: quote})
		if err != nil {
			t.Fatal(err)
		}
		refs[i] = FindingActivityRef{ActivityID: id, Kind: "tool_output", Quote: quote}
	}
	finding, err := es.RecordFinding(context.Background(), RecordFindingInput{TaskID: task.ID, Name: "many references", Severity: "medium", Worker: "reviewer", ActivityRefs: refs})
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := d.GetFinding(finding.FindingID)
	if err != nil || loaded == nil || len(loaded.ActivityEvidence) != 25 {
		t.Fatalf("evidence persistence: %v / %+v", err, loaded)
	}
}
