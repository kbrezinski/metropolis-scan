package db

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// AssetAssessmentContext is a complete observed IT/OT context snapshot for an IP
// asset. It describes evidence provenance and never grants assessment permission.
type AssetAssessmentContext struct {
	Site          string `json:"site,omitempty"`
	Zone          string `json:"zone,omitempty"`
	Role          string `json:"role,omitempty"`
	Vendor        string `json:"vendor,omitempty"`
	Model         string `json:"model,omitempty"`
	Firmware      string `json:"firmware,omitempty"`
	Criticality   string `json:"criticality,omitempty"`
	SupportStatus string `json:"support_status,omitempty"`
	Source        string `json:"source"`
	ObservedAt    string `json:"observed_at"`
}

func (c *AssetAssessmentContext) extraJSON() (string, error) {
	if c == nil {
		return "{}", nil
	}
	for _, field := range []struct{ name, value string }{
		{"site", c.Site}, {"zone", c.Zone}, {"role", c.Role},
		{"vendor", c.Vendor}, {"model", c.Model}, {"firmware", c.Firmware},
		{"source", c.Source},
	} {
		if len(field.value) > 512 || strings.ContainsRune(field.value, '\x00') {
			return "", fmt.Errorf("assessment_context.%s exceeds 512 bytes or contains NUL", field.name)
		}
	}
	if strings.TrimSpace(c.Source) == "" {
		return "", fmt.Errorf("assessment_context.source is required")
	}
	observed, err := time.Parse(time.RFC3339Nano, c.ObservedAt)
	if err != nil {
		return "", fmt.Errorf("assessment_context.observed_at must be RFC3339 with a timezone")
	}
	switch c.Criticality {
	case "", "unknown", "low", "medium", "high", "critical":
	default:
		return "", fmt.Errorf("invalid assessment_context.criticality")
	}
	switch c.SupportStatus {
	case "", "unknown", "supported", "unsupported":
	default:
		return "", fmt.Errorf("invalid assessment_context.support_status")
	}
	snapshot := *c
	snapshot.ObservedAt = observed.UTC().Format(time.RFC3339Nano)
	data, err := json.Marshal(map[string]any{"assessment_context": struct {
		AssetAssessmentContext
		ObservedUnixMillis int64 `json:"observed_unix_millis"`
	}{snapshot, observed.UnixMilli()}})
	return string(data), err
}
