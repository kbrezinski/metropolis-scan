package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
)

func (s *Server) taskAssessmentProfile(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	if r.Method == http.MethodGet {
		profile, err := s.m.pg.TaskAssessmentProfile(r.Context(), id)
		if err != nil {
			writeErr(w, 500, "profile unavailable")
			return
		}
		writeJSON(w, 200, map[string]any{"profile": profile})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxCompanyMutationBodyBytes)
	var profile db.TaskAssessmentProfile
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&profile); err != nil {
		writeErr(w, 400, "invalid assessment profile")
		return
	}
	if err = profile.Validate(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err = s.m.pg.SaveTaskAssessmentProfile(r.Context(), id, profile); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "task not found")
			return
		}
		writeErr(w, 409, "profile update failed or version is stale")
		return
	}
	saved, err := s.m.pg.TaskAssessmentProfile(r.Context(), id)
	if err != nil {
		writeErr(w, 500, "profile saved but readback unavailable")
		return
	}
	writeJSON(w, 200, map[string]any{"profile": saved})
}
