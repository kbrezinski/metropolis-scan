package db

import (
	"strings"
	"testing"
)

func TestAIVSSRecordRequiresCalculatorSource(t *testing.T) {
	quote := `METROPOLIS_AIVSS {"finding_id":"fixture","path_id":"fixture-1","cvss_score":7.8,"aivss":9.5,"aivss_min":9.5,"aivss_max":9.5,"agentic_effect_class":"A2","evidence_incomplete":false,"provisional_class":false,"calculator_version":"1.5.0","specification_version":"1.0"}`
	record := parseAIVSSRecord("metropolis_aivss_assess", quote)
	if record == nil || record.AIVSS != 9.5 || record.CVSSScore != 7.8 {
		t.Fatalf("record: %+v", record)
	}
	if parseAIVSSRecord("Bash", quote) != nil {
		t.Fatal("unrelated tool accepted as calculator")
	}
	if parseAIVSSRecord("metropolis_aivss_assess", strings.Replace(quote, `"aivss":9.5`, `"aivss":11`, 1)) != nil {
		t.Fatal("invalid score accepted")
	}
	if parseAIVSSRecord("metropolis_aivss_assess", `METROPOLIS_AIVSS {}`) != nil {
		t.Fatal("incomplete record accepted")
	}
}
