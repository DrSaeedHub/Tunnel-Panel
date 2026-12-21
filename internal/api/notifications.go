package api

import (
	"net/http"
	"time"

	"github.com/sageparadax/Tunnel-Panel/internal/i18n"
)

// Telegram notifications.
//
// One endpoint sends a test message so an operator can confirm the token, chat
// and API base are right before relying on them. It is synchronous: the operator
// is waiting for the answer, so the result is reported rather than queued.

// requireNotifications answers clearly when the notifier is not wired, rather
// than letting a nil dereference become a 500.
func (s *Server) requireNotifications(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.notifications == nil {
			writeError(w, http.StatusServiceUnavailable, CodeUnavailable,
				i18n.T(r.Context(), "Telegram notifications are not available on this instance."), "", nil)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// testRequest is the optional body of the test endpoint. An empty body renders
// the configured template with sample values; a supplied text is sent verbatim.
type testRequest struct {
	Text string `json:"text,omitempty"`
}

// handleTelegramTest sends one test message and reports the outcome.
func (s *Server) handleTelegramTest(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	user := UserFromContext(r.Context())

	// A modest per-account limit: a test hits the network, so a stuck button or
	// a script must not turn into a stream of calls.
	if !s.allowTelegramTest(user.UserID) {
		writeError(w, http.StatusTooManyRequests, CodeRateLimited,
			i18n.T(ctx, "A test message was just sent. Wait a few seconds before sending another."), "", nil)
		return
	}

	req := testRequest{}
	if r.ContentLength > 0 {
		if !decodeJSON(w, r, &req) {
			return
		}
	}

	// A missing token or chat is a configuration problem, not an upstream one.
	if s.settings.Secret("notifications.telegram.bot_token") == "" ||
		s.settings.String("notifications.telegram.chat_id") == "" {
		writeError(w, http.StatusUnprocessableEntity, CodeValidationFailed,
			i18n.T(ctx, "Telegram is not configured: a bot token and a chat id are both required."), "", nil)
		return
	}

	if err := s.notifications.SendTest(ctx, req.Text); err != nil {
		s.log.Warn("sending a Telegram test message failed", "error", err)
		writeError(w, http.StatusBadGateway, CodeUnavailable, sentence(ctx, err.Error()), "", nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"detail": i18n.T(ctx, "The test message was sent."),
	})
}

// allowTelegramTest enforces one test per account per few seconds.
func (s *Server) allowTelegramTest(userID int64) bool {
	const interval = 5 * time.Second
	now := time.Now()

	s.notifyMu.Lock()
	defer s.notifyMu.Unlock()
	if last, ok := s.notifyLast[userID]; ok && now.Sub(last) < interval {
		return false
	}
	s.notifyLast[userID] = now
	return true
}
