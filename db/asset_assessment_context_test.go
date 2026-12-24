package db

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAssessmentContextLegacyAndSnapshot(t *testing.T) {
	var absent *AssetAssessmentContext
	value, err := absent.extraJSON()
	if err != nil || value != "{}" {
		t.Fatalf("legacy context: %q %v", value, err)
	}
	input := AssetAssessmentContext{Role: "plc", Site: "plant", Source: "inventory.json#asset-216", ObservedAt: "2026-12-22T10:00:00-05:00", Criticality: "high", SupportStatus: "unknown"}
	value, err = input.extraJSON()
	if err != nil {
		t.Fatal(err)
	}
	var result map[string]map[string]any
	if err = json.Unmarshal([]byte(value), &result); err != nil {
		t.Fatal(err)
	}
	snapshot := result["assessment_context"]
	if snapshot["role"] != "plc" || snapshot["observed_at"] != "2026-12-22T15:00:00Z" || snapshot["observed_unix_millis"] == nil {
		t.Fatalf("snapshot: %s", value)
	}
	if input.ObservedAt != "2026-12-22T10:00:00-05:00" {
		t.Fatal("input mutated")
	}
}

func TestAssessmentContextRejectsInvalidEvidence(t *testing.T) {
	cases := []AssetAssessmentContext{
		{ObservedAt: "2026-12-22T10:00:00Z"},
		{Source: "export", ObservedAt: "2026-12-22T10:00:00"},
		{Source: "export", ObservedAt: "2026-12-22T10:00:00Z", Criticality: "safe"},
		{Source: "export", ObservedAt: "2026-12-22T10:00:00Z", SupportStatus: "probably"},
		{Source: "export", ObservedAt: "2026-12-22T10:00:00Z", Role: "plc\x00"},
		{Source: strings.Repeat("x", 513), ObservedAt: "2026-12-22T10:00:00Z"},
	}
	for i, c := range cases {
		if _, err := c.extraJSON(); err == nil {
			t.Errorf("case %d accepted invalid context", i)
		}
	}
}

func TestAssessmentContextUpsertPreservesNewerSnapshot(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	input := UpsertIPReq{IP: "192.0.2.254", AssessmentContext: &AssetAssessmentContext{
		Role: "plc", Source: "fixture:new", ObservedAt: "2026-12-22T12:00:00Z", Criticality: "high",
	}}
	id, err := assets.UpsertIP(input)
	if err != nil {
		t.Fatal(err)
	}
	defer deleteAsset(d, id)
	input.AssessmentContext = &AssetAssessmentContext{Role: "scada", Source: "fixture:old", ObservedAt: "2026-12-21T12:00:00Z"}
	if _, err = assets.UpsertIP(input); err != nil {
		t.Fatal(err)
	}
	input.AssessmentContext = nil
	if _, err = assets.UpsertIP(input); err != nil {
		t.Fatal(err)
	}
	rows, err := assets.GetByIDs([]int64{id})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("assets returned: %d", len(rows))
	}
	context, ok := rows[0].Extra["assessment_context"].(map[string]any)
	if !ok || context["source"] != "fixture:new" || context["role"] != "plc" {
		t.Fatalf("context overwritten: %+v", rows[0].Extra)
	}
}
