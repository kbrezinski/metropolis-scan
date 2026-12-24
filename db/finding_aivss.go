package db

import (
	"encoding/json"
	"math"
	"strings"
)

// AIVSSCalculatorRecord is a compact record emitted by the pinned calculator.
// Its provenance is a matched task activity, not independent score attestation.
type AIVSSCalculatorRecord struct {
	CVSSVector           string  `json:"cvss_vector"`
	AIVSSVector          string  `json:"aivss_vector"`
	ModelAssigned        bool    `json:"model_assigned"`
	HumanConfirmed       bool    `json:"human_confirmed"`
	FindingID            string  `json:"finding_id"`
	PathID               string  `json:"path_id"`
	CVSSScore            float64 `json:"cvss_score"`
	AIVSS                float64 `json:"aivss"`
	AIVSSMin             float64 `json:"aivss_min"`
	AIVSSMax             float64 `json:"aivss_max"`
	EffectClass          string  `json:"agentic_effect_class"`
	EvidenceIncomplete   bool    `json:"evidence_incomplete"`
	ProvisionalClass     bool    `json:"provisional_class"`
	CalculatorVersion    string  `json:"calculator_version"`
	SpecificationVersion string  `json:"specification_version"`
}

func parseAIVSSRecord(tool, quote string) *AIVSSCalculatorRecord {
	const prefix = "METROPOLIS_AIVSS "
	if tool != "metropolis_aivss_assess" || !strings.HasPrefix(quote, prefix) {
		return nil
	}
	raw := []byte(strings.TrimPrefix(quote, prefix))
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return nil
	}
	for _, key := range []string{"finding_id", "path_id", "cvss_score", "aivss", "aivss_min", "aivss_max", "agentic_effect_class", "evidence_incomplete", "provisional_class", "calculator_version", "specification_version"} {
		if len(fields[key]) == 0 || string(fields[key]) == "null" {
			return nil
		}
	}
	var record AIVSSCalculatorRecord
	if json.Unmarshal(raw, &record) != nil {
		return nil
	}
	if record.FindingID == "" || record.PathID == "" || record.CalculatorVersion != "1.5.0" || record.SpecificationVersion != "1.0" {
		return nil
	}
	for _, value := range []float64{record.CVSSScore, record.AIVSS, record.AIVSSMin, record.AIVSSMax} {
		if math.IsNaN(value) || value < 0 || value > 10 {
			return nil
		}
	}
	if record.AIVSSMin > record.AIVSS || record.AIVSS > record.AIVSSMax || record.AIVSSMin < record.CVSSScore {
		return nil
	}
	switch record.EffectClass {
	case "A0", "A1", "A2", "AX":
	default:
		return nil
	}
	return &record
}
