package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestRevertTuningWithoutManagerIsServiceUnavailable covers CR-026: the
// handler refuses cleanly when no tuning manager is wired instead of panicking.
func TestRevertTuningWithoutManagerIsServiceUnavailable(t *testing.T) {
	s := &Server{}
	rec := httptest.NewRecorder()
	s.handleRevertTuning(rec, httptest.NewRequest(http.MethodPost, "/api/v1/system/tuning/revert", nil))

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("revert without a tuning manager = %d, want 503\nbody: %s", rec.Code, rec.Body.String())
	}
	var env ErrorEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decoding the error envelope failed: %v", err)
	}
	if env.Error.Code != CodeUnavailable {
		t.Errorf("error code = %q, want %q", env.Error.Code, CodeUnavailable)
	}
}
