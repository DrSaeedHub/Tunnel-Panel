package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFailedLoginLimitBlocksOnlyThatIPWithGenericResponse(t *testing.T) {
	h := newHarness(t, testWebPath)
	if rec := h.do(t, http.MethodPost, h.api("/auth/setup"),
		map[string]string{"username": testUser, "password": testPassword}); rec.Code != http.StatusCreated {
		t.Fatalf("setup = %d, want 201: %s", rec.Code, rec.Body.String())
	}

	login := func(ip, username, password string) *httptest.ResponseRecorder {
		return h.do(t, http.MethodPost, h.api("/auth/login"),
			map[string]string{"username": username, "password": password},
			func(r *http.Request) { r.RemoteAddr = ip + ":12345" })
	}

	for i := 0; i < 4; i++ {
		if rec := login("192.0.2.10", "unknown", "wrong"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("failed login %d = %d, want generic 401: %s", i+1, rec.Code, rec.Body.String())
		}
	}
	wrong := login("192.0.2.10", "unknown", "wrong")
	blocked := login("192.0.2.10", testUser, testPassword)
	if wrong.Code != http.StatusUnauthorized || blocked.Code != http.StatusUnauthorized {
		t.Fatalf("fifth failure/valid blocked login statuses = %d/%d, want 401/401", wrong.Code, blocked.Code)
	}
	if wrong.Body.String() != blocked.Body.String() {
		t.Errorf("blocked valid credentials disclosed a different response:\nwrong: %s\nblocked: %s", wrong.Body.String(), blocked.Body.String())
	}
	otherIP := login("192.0.2.11", testUser, testPassword)
	if otherIP.Code != http.StatusOK {
		t.Errorf("valid login from another IP = %d, want 200: %s", otherIP.Code, otherIP.Body.String())
	}
}

func TestHoneyPotLoginBlocksOnlyTheSourceIP(t *testing.T) {
	h := newHarness(t, testWebPath)
	if rec := h.do(t, http.MethodPost, h.api("/auth/setup"),
		map[string]string{"username": testUser, "password": testPassword}); rec.Code != http.StatusCreated {
		t.Fatalf("setup = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	if _, err := h.settings.Update(context.Background(), map[string]any{
		"security.login_honeypot_usernames": []any{"administrator-decoy"},
	}, nil); err != nil {
		t.Fatalf("configuring HoneyPot usernames failed: %v", err)
	}
	login := func(ip, username, password string) *httptest.ResponseRecorder {
		return h.do(t, http.MethodPost, h.api("/auth/login"),
			map[string]string{"username": username, "password": password},
			func(r *http.Request) { r.RemoteAddr = ip + ":12345" })
	}
	decoy := login("198.51.100.20", "ADMINISTRATOR-DECOY", "whatever")
	validBlocked := login("198.51.100.20", testUser, testPassword)
	if decoy.Code != http.StatusUnauthorized || validBlocked.Code != http.StatusUnauthorized {
		t.Fatalf("HoneyPot/blocked valid login statuses = %d/%d, want 401/401", decoy.Code, validBlocked.Code)
	}
	if decoy.Body.String() != validBlocked.Body.String() {
		t.Errorf("HoneyPot exposed its trigger through response differences:\ndecoy: %s\nblocked: %s", decoy.Body.String(), validBlocked.Body.String())
	}
	var auditReason string
	if err := h.db.Read.QueryRow(`SELECT ErrorMessage FROM AuditLog WHERE TargetID = ? ORDER BY AuditLogID DESC LIMIT 1`, "ADMINISTRATOR-DECOY").Scan(&auditReason); err != nil {
		t.Fatalf("reading HoneyPot audit record failed: %v", err)
	}
	if auditReason == "" {
		t.Error("HoneyPot audit record did not retain its reason")
	}
	otherIP := login("198.51.100.21", testUser, testPassword)
	if otherIP.Code != http.StatusOK {
		t.Errorf("valid login from another IP = %d, want 200: %s", otherIP.Code, otherIP.Body.String())
	}
}
