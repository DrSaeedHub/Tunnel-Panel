package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/drs/gre-panel/internal/audit"
	"github.com/drs/gre-panel/internal/auth"
	"github.com/drs/gre-panel/internal/i18n"
	"github.com/drs/gre-panel/internal/model"
)

// setupRequest is the body of POST /auth/setup.
type setupRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// loginRequest is the body of POST /auth/login.
type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// updateMeRequest is the body of PUT /auth/me. Both changes are optional, but
// either one requires the current password: a stolen session must not be enough
// to take over the account.
type updateMeRequest struct {
	Username        *string `json:"username,omitempty"`
	CurrentPassword string  `json:"current_password"`
	NewPassword     *string `json:"new_password,omitempty"`
}

// userResponse is the public view of an operator account. The password hash is
// not part of it, by construction rather than by omission.
type userResponse struct {
	UserID           int64   `json:"user_id"`
	Username         string  `json:"username"`
	IsActive         bool    `json:"is_active"`
	LastLoginDate    *string `json:"last_login_date"`
	FailedLoginCount int     `json:"failed_login_count"`
	LockedUntilDate  *string `json:"locked_until_date"`
	CreatedDate      string  `json:"created_date"`
}

func toUserResponse(u *model.AppUser) userResponse {
	return userResponse{
		UserID:           u.UserID,
		Username:         u.Username,
		IsActive:         u.IsActive,
		LastLoginDate:    u.LastLoginDate,
		FailedLoginCount: u.FailedLoginCount,
		LockedUntilDate:  u.LockedUntilDate,
		CreatedDate:      u.CreatedDate,
	}
}

// sessionResponse is returned by setup, login, and refresh. The tokens
// themselves stay in httpOnly cookies; only their expiry is disclosed, so the
// frontend can refresh before they lapse.
type sessionResponse struct {
	User             userResponse `json:"user"`
	AccessExpiresAt  string       `json:"access_expires_at"`
	RefreshExpiresAt string       `json:"refresh_expires_at"`
	CsrfToken        string       `json:"csrf_token"`
}

// handleSetup creates the first operator account. It is one of the two
// endpoints reachable before setup is done, and it refuses once any account
// exists (§18).
func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	ctx := r.Context()

	exists, err := s.auth.HasUser(ctx)
	if err != nil {
		s.log.Error("checking setup state failed", "error", err)
		writeError(w, http.StatusServiceUnavailable, CodeUnavailable,
			i18n.T(ctx, "The panel could not read its database."), "", nil)
		return
	}
	if exists {
		writeError(w, http.StatusConflict, CodeSetupComplete,
			i18n.T(ctx, "An operator account already exists. Sign in instead."), "", nil)
		return
	}

	var req setupRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	user, err := s.auth.Setup(ctx, req.Username, req.Password)
	if err != nil {
		s.writeCredentialPolicyError(w, r, err)
		return
	}

	s.log.Info("first operator account created", "user_id", user.UserID)
	s.writeSession(w, r, user, http.StatusCreated)
	s.audit.Write(r.Context(), audit.Entry{
		ActionID: model.AuditActionLogin, UserID: &user.UserID,
		TargetType: "AppUser", TargetID: itoa(user.UserID),
		Request:   map[string]any{"username": user.Username, "endpoint": "setup"},
		IsSuccess: true, Duration: time.Since(start), ClientIP: ClientIP(r),
	})
}

// handleLogin authenticates an operator.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	var req loginRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	clientIP := ClientIP(r)

	ctx := r.Context()
	user, err := s.auth.Authenticate(ctx, req.Username, req.Password, clientIP)
	if err != nil {
		s.auditFailedLogin(ctx, req.Username, clientIP, err, time.Since(start))

		var locked *auth.LockedError
		switch {
		case errors.As(err, &locked):
			writeError(w, http.StatusTooManyRequests, CodeAccountLocked,
				i18n.T(ctx, "Too many failed sign-in attempts. Try again later."), "",
				map[string]any{"locked_until": model.FormatTime(locked.Until)})
		case errors.Is(err, auth.ErrRateLimited):
			writeError(w, http.StatusTooManyRequests, CodeRateLimited,
				i18n.T(ctx, "Too many sign-in attempts. Try again in a minute."), "", nil)
		case errors.Is(err, auth.ErrAccountInactive):
			writeError(w, http.StatusForbidden, CodeAccountInactive,
				i18n.T(ctx, "This account is not active."), "", nil)
		case errors.Is(err, auth.ErrHoneyPotAttempt), errors.Is(err, auth.ErrLockoutStateCorrupt), errors.Is(err, auth.ErrInvalidCredentials):
			// Deliberately identical for an unknown username and a wrong
			// password: telling them apart would enumerate accounts (§18).
			writeError(w, http.StatusUnauthorized, CodeInvalidCredentials,
				i18n.T(ctx, "Invalid username or password."), "", nil)
		default:
			s.log.Error("authentication failed", "error", err)
			writeError(w, http.StatusInternalServerError, CodeInternal,
				i18n.T(ctx, "The sign-in could not be completed."), "", nil)
		}
		return
	}

	s.writeSession(w, r, user, http.StatusOK)
	s.audit.Write(r.Context(), audit.Entry{
		ActionID: model.AuditActionLogin, UserID: &user.UserID,
		TargetType: "AppUser", TargetID: itoa(user.UserID),
		Request:   map[string]any{"username": user.Username},
		IsSuccess: true, Duration: time.Since(start), ClientIP: clientIP,
	})
}

func (s *Server) auditFailedLogin(ctx context.Context, username, clientIP string, cause error, took time.Duration) {
	s.audit.Write(ctx, audit.Entry{
		ActionID:   model.AuditActionLoginFailed,
		TargetType: "AppUser", TargetID: username,
		Request:      map[string]any{"username": username},
		IsSuccess:    false,
		ErrorMessage: failedLoginMessage(ctx, cause),
		Duration:     took, ClientIP: clientIP,
	})
}

// failedLoginMessage is why a sign-in failed, as the history page shows it: in
// the language of the request that failed. A lockout carries its time, so it is
// said here rather than taken from the error's own English.
func failedLoginMessage(ctx context.Context, cause error) string {
	var locked *auth.LockedError
	if errors.As(cause, &locked) {
		return i18n.T(ctx, "account is locked until %s", model.FormatTime(locked.Until))
	}
	return i18n.Tr(ctx, cause.Error())
}

// handleRefresh exchanges a valid refresh token for a new session. The refresh
// token is read from its cookie, so a script that somehow ran on the page
// cannot mint itself a fresh session.
func (s *Server) handleRefresh(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	token := auth.CookieValue(r, auth.CookieRefresh)
	if token == "" {
		token = auth.BearerToken(r)
	}
	if token == "" {
		writeError(w, http.StatusUnauthorized, CodeUnauthenticated,
			i18n.T(ctx, "No refresh token was supplied."), "", nil)
		return
	}

	user, access, accessExpiry, refresh, refreshExpiry, err := s.auth.RefreshSession(ctx, token)
	if err != nil {
		// Clear the cookies only when the session really is unusable. A reuse
		// race between two tabs, or a transient server failure, must not sign
		// the browser out while a valid session may still exist (CR-003).
		invalid := errors.Is(err, auth.ErrTokenSuperseded) ||
			errors.Is(err, auth.ErrSessionExpired) ||
			errors.Is(err, auth.ErrAccountInactive) ||
			errors.Is(err, auth.ErrTokenInvalid) ||
			errors.Is(err, auth.ErrTokenWrongUse)
		if invalid {
			s.cookies.Clear(w, r)
		}
		switch {
		case errors.Is(err, auth.ErrTokenSuperseded):
			writeError(w, http.StatusUnauthorized, CodeUnauthenticated,
				i18n.T(ctx, "This session ended when the password was changed. Sign in again."), "", nil)
		case errors.Is(err, auth.ErrRefreshReused):
			writeError(w, http.StatusUnauthorized, CodeUnauthenticated,
				i18n.T(ctx, "This refresh token has already been used. Sign in again."), "", nil)
		case errors.Is(err, auth.ErrSessionExpired):
			writeError(w, http.StatusUnauthorized, CodeUnauthenticated,
				i18n.T(ctx, "This session has reached its maximum lifetime. Sign in again."), "", nil)
		case errors.Is(err, auth.ErrAccountInactive):
			writeError(w, http.StatusForbidden, CodeAccountInactive,
				i18n.T(ctx, "This account is not active."), "", nil)
		case errors.Is(err, auth.ErrTokenInvalid), errors.Is(err, auth.ErrTokenWrongUse):
			writeError(w, http.StatusUnauthorized, CodeUnauthenticated,
				i18n.T(ctx, "The refresh token is not valid. Sign in again."), "", nil)
		default:
			s.log.Error("resolving refresh token failed", "error", err)
			writeError(w, http.StatusInternalServerError, CodeInternal,
				i18n.T(ctx, "The session could not be refreshed."), "", nil)
		}
		return
	}
	s.writeIssuedSession(w, r, user, access, accessExpiry, refresh, refreshExpiry, http.StatusOK)
}

// handleLogout clears the session cookies. It succeeds even without a valid
// session, because the point is to end up signed out.
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	var userID *int64
	if token := auth.CookieValue(r, auth.CookieAccess); token != "" {
		if user, _, err := s.auth.ResolveToken(r.Context(), token, auth.UseAccess); err == nil {
			userID = &user.UserID
		}
	}
	// Clearing the cookies ends the session only in this browser. The refresh
	// family lives on the server, and a copied refresh token would keep
	// exchanging for the rest of its absolute lifetime unless it is revoked
	// here (A3-006).
	if refresh := auth.CookieValue(r, auth.CookieRefresh); refresh != "" {
		if err := s.auth.RevokeRefresh(refresh, r.Context()); err != nil {
			s.log.Error("revoking refresh session during sign-out failed", "error", err)
		}
	}
	s.cookies.Clear(w, r)
	writeJSON(w, http.StatusOK, map[string]any{"signed_out": true})

	s.audit.Write(r.Context(), audit.Entry{
		ActionID: model.AuditActionLogout, UserID: userID,
		TargetType: "AppUser", IsSuccess: true, ClientIP: ClientIP(r),
	})
}

// handleMe returns the signed-in operator.
func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	user := UserFromContext(r.Context())
	writeJSON(w, http.StatusOK, toUserResponse(user))
}

// handleUpdateMe changes the username, the password, or both. A password change
// increments TokenVersion, which signs every session out — including this one,
// so a fresh session is issued in the same response.
func (s *Server) handleUpdateMe(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	ctx := r.Context()
	user := UserFromContext(ctx)

	var req updateMeRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Username == nil && req.NewPassword == nil {
		writeError(w, http.StatusBadRequest, CodeInvalidRequest,
			i18n.T(ctx, "Supply a new username, a new password, or both."), "", nil)
		return
	}

	action := accountUpdateAction(&req)
	updated, err := s.auth.UpdateAccount(ctx, user.UserID, req.CurrentPassword, req.Username, req.NewPassword)
	if err != nil {
		s.auditAccountUpdateFailure(ctx, r, user, &req, action, err, time.Since(start))
		s.writeCredentialPolicyError(w, r, err)
		return
	}
	passwordChanged := req.NewPassword != nil

	s.audit.Write(r.Context(), audit.Entry{
		ActionID: action, UserID: &updated.UserID,
		TargetType: "AppUser", TargetID: itoa(updated.UserID),
		Request: map[string]any{
			"username_changed": req.Username != nil,
			"password_changed": passwordChanged,
		},
		IsSuccess: true, Duration: time.Since(start), ClientIP: ClientIP(r),
	})

	// Reissue so the caller is not signed out by their own password change.
	s.writeSession(w, r, updated, http.StatusOK)
}

// accountUpdateAction names the audit action for a change that may touch the
// username, the password, or both.
func accountUpdateAction(req *updateMeRequest) int64 {
	if req.NewPassword != nil {
		return model.AuditActionPasswordChange
	}
	if req.Username != nil {
		return model.AuditActionUsernameChange
	}
	return model.AuditActionSettingUpdate
}

// auditAccountUpdateFailure records a refused account change, so an attempt
// that changed nothing still leaves a trace (CR-025).
func (s *Server) auditAccountUpdateFailure(ctx context.Context, r *http.Request, user *model.AppUser,
	req *updateMeRequest, action int64, cause error, took time.Duration) {

	s.audit.Write(ctx, audit.Entry{
		ActionID: action, UserID: &user.UserID,
		TargetType: "AppUser", TargetID: itoa(user.UserID),
		Request: map[string]any{
			"username_changed": req.Username != nil,
			"password_changed": req.NewPassword != nil,
		},
		IsSuccess:    false,
		ErrorMessage: i18n.Tr(ctx, cause.Error()),
		Duration:     took, ClientIP: ClientIP(r),
	})
}

// writeSession issues tokens, sets the cookies, and returns the session body.
func (s *Server) writeSession(w http.ResponseWriter, r *http.Request, user *model.AppUser, status int) {
	access, accessExpiry, refresh, refreshExpiry, err := s.auth.IssueSession(user, r.Context())
	if err != nil {
		s.log.Error("issuing session failed", "error", err, "user_id", user.UserID)
		writeError(w, http.StatusInternalServerError, CodeInternal,
			i18n.T(r.Context(), "The session could not be created."), "", nil)
		return
	}
	s.writeIssuedSession(w, r, user, access, accessExpiry, refresh, refreshExpiry, status)
}

// writeIssuedSession sets the cookies and writes the body for tokens that have
// already been issued, so login and refresh return exactly the same shape.
func (s *Server) writeIssuedSession(w http.ResponseWriter, r *http.Request, user *model.AppUser,
	access string, accessExpiry time.Time, refresh string, refreshExpiry time.Time, status int) {
	csrf, err := auth.NewCSRFToken()
	if err != nil {
		s.log.Error("generating CSRF token failed", "error", err)
		writeError(w, http.StatusInternalServerError, CodeInternal,
			i18n.T(r.Context(), "The session could not be created."), "", nil)
		return
	}

	s.cookies.SetSession(w, r, access, accessExpiry, refresh, refreshExpiry, csrf)
	writeJSON(w, status, sessionResponse{
		User:             toUserResponse(user),
		AccessExpiresAt:  model.FormatTime(accessExpiry),
		RefreshExpiresAt: model.FormatTime(refreshExpiry),
		CsrfToken:        csrf,
	})
}

// writeCredentialPolicyError maps the credential and account errors onto the
// envelope, keeping the field pointer accurate so the frontend can highlight
// the offending input.
//
// The policy errors stay sentinels the service compares with errors.Is; they
// become sentences here. The two length limits carry a number, so they are said
// whole with it; the rest were marked where they are defined and are said
// through Tr.
func (s *Server) writeCredentialPolicyError(w http.ResponseWriter, r *http.Request, err error) {
	ctx := r.Context()
	switch {
	case errors.Is(err, auth.ErrPasswordTooShort):
		writeError(w, http.StatusUnprocessableEntity, CodeValidationFailed,
			i18n.T(ctx, "Password must be at least %d characters.", auth.MinPasswordLength), "password", nil)
	case errors.Is(err, auth.ErrPasswordTooLong):
		writeError(w, http.StatusUnprocessableEntity, CodeValidationFailed,
			i18n.T(ctx, "Password must be at most %d characters.", auth.MaxPasswordLength), "password", nil)
	case errors.Is(err, auth.ErrPasswordWeak):
		writeError(w, http.StatusUnprocessableEntity, CodeValidationFailed,
			sentence(ctx, err.Error()), "password", nil)
	case errors.Is(err, auth.ErrInvalidUsername):
		writeError(w, http.StatusUnprocessableEntity, CodeValidationFailed,
			sentence(ctx, err.Error()), "username", nil)
	case errors.Is(err, auth.ErrUsernameTaken):
		writeError(w, http.StatusConflict, CodeConflict,
			i18n.T(ctx, "That username is already in use."), "username", nil)
	case errors.Is(err, auth.ErrInvalidCredentials):
		writeError(w, http.StatusUnauthorized, CodeInvalidCredentials,
			i18n.T(ctx, "The current password is not correct."), "current_password", nil)
	case errors.Is(err, auth.ErrSetupComplete):
		writeError(w, http.StatusConflict, CodeSetupComplete,
			i18n.T(ctx, "An operator account already exists. Sign in instead."), "", nil)
	default:
		s.log.Error("account operation failed", "error", err)
		writeError(w, http.StatusInternalServerError, CodeInternal,
			i18n.T(ctx, "The request could not be completed."), "", nil)
	}
}
