package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/drs/gre-panel/internal/auth"
)

// TestRefreshTokenCannotBeReusedThroughTheApi covers CR-024 at the HTTP layer:
// replaying the refresh cookie after it has been exchanged is refused.
func TestRefreshTokenCannotBeReusedThroughTheApi(t *testing.T) {
	h := newHarness(t, testWebPath)

	setup := h.do(t, http.MethodPost, h.api("/auth/setup"),
		map[string]string{"username": testUser, "password": testPassword})
	if setup.Code != http.StatusCreated {
		t.Fatalf("POST /auth/setup = %d\nbody: %s", setup.Code, setup.Body.String())
	}
	originalRefresh, originalCSRF := responseCookie(t, setup, auth.CookieRefresh), responseCookie(t, setup, auth.CookieCSRF)
	if originalRefresh == nil || originalCSRF == nil {
		t.Fatalf("setup did not set the refresh and CSRF cookies: %+v", setup.Result().Cookies())
	}

	withRefresh := func(refresh, csrf *http.Cookie) func(*http.Request) {
		return func(req *http.Request) {
			req.AddCookie(&http.Cookie{Name: auth.CookieRefresh, Value: refresh.Value})
			req.AddCookie(&http.Cookie{Name: auth.CookieCSRF, Value: csrf.Value})
			req.Header.Set(auth.CSRFHeader, csrf.Value)
		}
	}

	first := h.do(t, http.MethodPost, h.api("/auth/refresh"), nil, withRefresh(originalRefresh, originalCSRF))
	if first.Code != http.StatusOK {
		t.Fatalf("the first refresh = %d\nbody: %s", first.Code, first.Body.String())
	}
	rotated := responseCookie(t, first, auth.CookieRefresh)
	if rotated == nil || rotated.Value == originalRefresh.Value {
		t.Fatalf("the refresh cookie was not rotated: %+v", rotated)
	}

	replay := h.do(t, http.MethodPost, h.api("/auth/refresh"), nil, withRefresh(originalRefresh, originalCSRF))
	if replay.Code != http.StatusUnauthorized {
		t.Fatalf("replaying the old refresh token = %d, want 401\nbody: %s", replay.Code, replay.Body.String())
	}
	var env ErrorEnvelope
	if err := json.Unmarshal(replay.Body.Bytes(), &env); err != nil {
		t.Fatalf("decoding the error envelope failed: %v", err)
	}
	if env.Error.Code != CodeUnauthenticated {
		t.Errorf("error code = %q, want %q", env.Error.Code, CodeUnauthenticated)
	}

	rotatedCSRF := responseCookie(t, first, auth.CookieCSRF)
	if rotatedCSRF == nil {
		t.Fatal("the refresh response did not set a CSRF cookie")
	}
	next := h.do(t, http.MethodPost, h.api("/auth/refresh"), nil, withRefresh(rotated, rotatedCSRF))
	if next.Code != http.StatusOK {
		t.Fatalf("the rotated refresh token = %d\nbody: %s", next.Code, next.Body.String())
	}
}

func responseCookie(t *testing.T, rec interface{ Result() *http.Response }, name string) *http.Cookie {
	t.Helper()
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == name {
			return cookie
		}
	}
	return nil
}
