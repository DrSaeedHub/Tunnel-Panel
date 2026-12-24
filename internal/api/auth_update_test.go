package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
)

// TestRejectedAccountChangeLeavesNoRename covers CR-025 through the API: a new
// password that fails policy must not rename the account, and the refusal must
// still be audited.
func TestRejectedAccountChangeLeavesNoRename(t *testing.T) {
	h := newHarness(t, testWebPath)
	c, api := session(t, h)

	resp, body := c.request(http.MethodPut, api+"/auth/me", map[string]any{
		"username":         "renamed",
		"current_password": testPassword,
		"new_password":     "",
	})
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("PUT /auth/me with a rejected password = %d, want 422\nbody: %s", resp.StatusCode, body)
	}

	var me userResponse
	resp, body = c.request(http.MethodGet, api+"/auth/me", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /auth/me = %d\nbody: %s", resp.StatusCode, body)
	}
	if err := json.Unmarshal(body, &me); err != nil {
		t.Fatalf("decoding /auth/me failed: %v", err)
	}
	if me.Username != testUser {
		t.Errorf("username = %q after a rejected change, want %q", me.Username, testUser)
	}

	var failed int
	if err := h.db.Read.QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM AuditLog WHERE IsSuccess = 0 AND TargetType = 'AppUser'`).Scan(&failed); err != nil {
		t.Fatalf("reading the audit log failed: %v", err)
	}
	if failed == 0 {
		t.Error("a refused account change left no audit entry")
	}
}
