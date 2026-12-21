package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/sageparadax/Tunnel-Panel/internal/auth"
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

	rotatedCSRF := responseCookie(t, first, auth.CookieCSRF)
	if rotatedCSRF == nil {
		t.Fatal("the refresh response did not set a CSRF cookie")
	}
	next := h.do(t, http.MethodPost, h.api("/auth/refresh"), nil, withRefresh(rotated, rotatedCSRF))
	if next.Code != http.StatusOK {
		t.Fatalf("the rotated refresh token = %d\nbody: %s", next.Code, next.Body.String())
	}

	// Replaying the original, older token is detected as reuse. CR-005 then
	// revokes the whole family, so the couple of assertions above have to run
	// before this point.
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

// clearedCookie reports the cookie the handler expired, or nil when it was left
// alone. A cookie with MaxAge < 0 is how http.SetCookie deletes one.
func clearedCookie(rec interface{ Result() *http.Response }, name string) *http.Cookie {
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == name && cookie.MaxAge < 0 {
			return cookie
		}
	}
	return nil
}

func refreshSession(t *testing.T, h *harness) (*http.Cookie, *http.Cookie) {
	t.Helper()
	setup := h.do(t, http.MethodPost, h.api("/auth/setup"),
		map[string]string{"username": testUser, "password": testPassword})
	if setup.Code != http.StatusCreated {
		t.Fatalf("POST /auth/setup = %d\nbody: %s", setup.Code, setup.Body.String())
	}
	refresh, csrf := responseCookie(t, setup, auth.CookieRefresh), responseCookie(t, setup, auth.CookieCSRF)
	if refresh == nil || csrf == nil {
		t.Fatalf("setup did not set the refresh and CSRF cookies: %+v", setup.Result().Cookies())
	}
	return refresh, csrf
}

// TestReusedRefreshDoesNotClearTheCookies covers CR-003: when two tabs refresh
// with the same token, the loser gets ErrRefreshReused. It must not expire the
// cookies the winner was just given, or the whole browser is signed out.
func TestReusedRefreshDoesNotClearTheCookies(t *testing.T) {
	h := newHarness(t, testWebPath)
	original, csrf := refreshSession(t, h)

	with := func(refresh, csrf *http.Cookie) func(*http.Request) {
		return func(req *http.Request) {
			req.AddCookie(&http.Cookie{Name: auth.CookieRefresh, Value: refresh.Value})
			req.AddCookie(&http.Cookie{Name: auth.CookieCSRF, Value: csrf.Value})
			req.Header.Set(auth.CSRFHeader, csrf.Value)
		}
	}

	first := h.do(t, http.MethodPost, h.api("/auth/refresh"), nil, with(original, csrf))
	if first.Code != http.StatusOK {
		t.Fatalf("the first refresh = %d\nbody: %s", first.Code, first.Body.String())
	}
	rotated := responseCookie(t, first, auth.CookieRefresh)
	if rotated == nil {
		t.Fatal("the first refresh did not rotate the cookie")
	}

	replay := h.do(t, http.MethodPost, h.api("/auth/refresh"), nil, with(original, csrf))
	if replay.Code != http.StatusUnauthorized {
		t.Fatalf("replaying the old token = %d, want 401\nbody: %s", replay.Code, replay.Body.String())
	}
	for _, name := range []string{auth.CookieAccess, auth.CookieRefresh, auth.CookieCSRF} {
		if clearedCookie(replay, name) != nil {
			t.Errorf("a reuse race expired the %s cookie; the winning tab would be signed out", name)
		}
	}
}

// TestTransientRefreshFailureDoesNotClearTheCookies covers the other half of
// CR-003: a 500 from the refresh handler is not proof that the session is dead,
// so the cookies must survive it.
func TestTransientRefreshFailureDoesNotClearTheCookies(t *testing.T) {
	h := newHarness(t, testWebPath)
	refresh, csrf := refreshSession(t, h)

	// Break the database the way an operational fault would: resolving the
	// token now fails inside the handler, which is the default 500 branch.
	if err := h.db.Close(); err != nil {
		t.Fatalf("closing the database failed: %v", err)
	}

	rec := h.do(t, http.MethodPost, h.api("/auth/refresh"), nil, func(req *http.Request) {
		req.AddCookie(&http.Cookie{Name: auth.CookieRefresh, Value: refresh.Value})
		req.AddCookie(&http.Cookie{Name: auth.CookieCSRF, Value: csrf.Value})
		req.Header.Set(auth.CSRFHeader, csrf.Value)
	})
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("a transient refresh failure = %d, want 500\nbody: %s", rec.Code, rec.Body.String())
	}
	if clearedCookie(rec, auth.CookieRefresh) != nil {
		t.Error("a transient 500 expired the refresh cookie; the session may still be valid")
	}
}

// TestLogoutRevokesTheRefreshFamily covers A3-006: after signing out, the
// refresh token that was in the browser cannot exchange for a new session.
func TestLogoutRevokesTheRefreshFamily(t *testing.T) {
	h := newHarness(t, testWebPath)
	refresh, csrf := refreshSession(t, h)

	logout := h.do(t, http.MethodPost, h.api("/auth/logout"), nil, func(req *http.Request) {
		req.AddCookie(&http.Cookie{Name: auth.CookieRefresh, Value: refresh.Value})
		req.AddCookie(&http.Cookie{Name: auth.CookieCSRF, Value: csrf.Value})
		req.Header.Set(auth.CSRFHeader, csrf.Value)
	})
	if logout.Code != http.StatusOK {
		t.Fatalf("POST /auth/logout = %d, want 200\nbody: %s", logout.Code, logout.Body.String())
	}

	after := h.do(t, http.MethodPost, h.api("/auth/refresh"), nil, func(req *http.Request) {
		req.AddCookie(&http.Cookie{Name: auth.CookieRefresh, Value: refresh.Value})
		req.AddCookie(&http.Cookie{Name: auth.CookieCSRF, Value: csrf.Value})
		req.Header.Set(auth.CSRFHeader, csrf.Value)
	})
	if after.Code != http.StatusUnauthorized {
		t.Fatalf("the refresh token still worked after logout = %d, want 401\nbody: %s",
			after.Code, after.Body.String())
	}
}
