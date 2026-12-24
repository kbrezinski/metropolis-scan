package intercept

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"time"
)

// AssessmentProfilesEnabled requires explicit operator opt-in; unset retains upstream behavior.
func AssessmentProfilesEnabled() bool { return os.Getenv("ARTEX_ASSESSMENT_PROFILES") == "true" }

// CheckAssessmentProfile runs before discretionary interception rules. Existing
// tasks without a profile retain their previous behavior.
func (i *Interceptor) CheckAssessmentProfile(ctx context.Context, tool string, input []byte) error {
	// Database-free guards have no profile subsystem. Real store errors below
	// remain fail-closed for configured deployments.
	if !AssessmentProfilesEnabled() || i == nil || i.db == nil {
		return nil
	}
	scope, ok := TargetScopeFromContext(ctx)
	if !ok || scope.TaskID == "" {
		return nil
	}
	id, err := strconv.ParseInt(scope.TaskID, 10, 64)
	if err != nil || id <= 0 {
		return fmt.Errorf("assessment profile task identity is invalid")
	}
	profile, err := i.db.TaskAssessmentProfile(ctx, id)
	if err != nil {
		return fmt.Errorf("assessment profile could not be loaded")
	}
	if profile == nil {
		return nil
	}
	tools := []string{tool}
	if inner, _, wrapped := UnwrapExtraTool(tool, input); wrapped {
		tools = append(tools, inner)
	}
	for _, name := range tools {
		err = profile.Authorize(name, time.Now())
		if emit := TaskActivityEmitter(ctx); emit != nil {
			emit(profileDecisionActivity(profile.Version, name, err))
		}
		if err != nil {
			return err
		}
	}
	return nil
}
