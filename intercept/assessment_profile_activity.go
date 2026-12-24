package intercept

import (
	"encoding/json"
	"github.com/Autumn-27/artex/db"
)

func profileDecisionActivity(version int64, tool string, decision error) db.Activity {
	outcome := "allowed"
	if decision != nil {
		outcome = "denied"
	}
	metadata, _ := json.Marshal(map[string]any{"profile_version": version, "tool": tool, "outcome": outcome})
	return db.Activity{Worker: "system", Kind: "assessment_profile", Tool: tool, Summary: "Assessment profile " + outcome, Metadata: metadata}
}
