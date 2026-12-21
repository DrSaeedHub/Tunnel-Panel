package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sageparadax/Tunnel-Panel/internal/audit"
	"github.com/sageparadax/Tunnel-Panel/internal/i18n"
	"github.com/sageparadax/Tunnel-Panel/internal/model"
	"github.com/sageparadax/Tunnel-Panel/internal/settings"
)

// settingsResponse is the body of GET /settings: the effective value of every
// setting, keyed by setting key.
type settingsResponse struct {
	Settings map[string]any `json:"settings"`
}

// schemaResponse is the body of GET /settings/schema. It carries the full
// metadata for every setting alongside its current value, so the frontend can
// render the settings screen generically from one request (§5.3).
type schemaResponse struct {
	Settings   []settings.SchemaEntry `json:"settings"`
	Categories []string               `json:"categories"`
}

// resetRequest is the body of POST /settings/reset. An empty or absent key list
// resets every setting.
type resetRequest struct {
	Keys []string `json:"keys,omitempty"`
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, settingsResponse{Settings: s.settings.All()})
}

func (s *Server) handleGetSettingsSchema(w http.ResponseWriter, r *http.Request) {
	entries := translateSchema(r.Context(), s.settings.Schema())

	// Categories are returned in first-appearance order, which is the
	// specification order, so the UI does not have to invent a grouping.
	seen := map[string]bool{}
	categories := make([]string, 0, 9)
	for _, e := range entries {
		if !seen[e.Category] {
			seen[e.Category] = true
			categories = append(categories, e.Category)
		}
	}
	writeJSON(w, http.StatusOK, schemaResponse{Settings: entries, Categories: categories})
}

// translateSchema says the words of the schema -- each setting's label,
// description and unit, and the titles of the values a lookup offers -- in the
// language of the request. Keys, types and values are the API's own and stay
// as they are.
func translateSchema(ctx context.Context, entries []settings.SchemaEntry) []settings.SchemaEntry {
	for i := range entries {
		e := &entries[i]
		e.Label = i18n.Tr(ctx, e.Label)
		e.Description = i18n.Tr(ctx, e.Description)
		e.Unit = i18n.Tr(ctx, e.Unit)
		// The options are shared with the declarations the store serves from,
		// so they are copied before anything in them is changed.
		if options := e.Constraints.Options; len(options) > 0 {
			translated := make([]settings.Option, len(options))
			for j, option := range options {
				translated[j] = settings.Option{Value: option.Value, Label: i18n.Tr(ctx, option.Label)}
			}
			e.Constraints.Options = translated
		}
	}
	return entries
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	user := UserFromContext(r.Context())

	var updates map[string]any
	if !decodeJSON(w, r, &updates) {
		return
	}
	if len(updates) == 0 {
		writeError(w, http.StatusBadRequest, CodeInvalidRequest,
			i18n.T(r.Context(), "Supply at least one setting to change."), "", nil)
		return
	}

	changed, err := s.settings.Update(r.Context(), updates, &user.UserID)
	if err != nil {
		var verr *settings.ValidationError
		if errors.As(err, &verr) {
			// One message per rejected key, so the frontend can mark each field
			// rather than showing a single opaque failure (§5.3).
			details := make(map[string]any, len(verr.Errors))
			for k, msg := range verr.Errors {
				details[k] = msg
			}
			writeError(w, http.StatusUnprocessableEntity, CodeValidationFailed,
				i18n.T(r.Context(), "Some settings could not be saved."), "", details)
			return
		}
		s.log.Error("updating settings failed", "error", err)
		writeError(w, http.StatusInternalServerError, CodeInternal,
			i18n.T(r.Context(), "The settings could not be saved."), "", nil)
		return
	}

	s.auditSettingChange(w, r, user.UserID, updates, changed, start)
}

func (s *Server) handleResetSettings(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	user := UserFromContext(r.Context())

	req := resetRequest{}
	if r.ContentLength > 0 {
		if !decodeJSON(w, r, &req) {
			return
		}
	}

	changed, err := s.settings.Reset(r.Context(), req.Keys)
	if err != nil {
		var verr *settings.ValidationError
		if errors.As(err, &verr) {
			details := make(map[string]any, len(verr.Errors))
			for k, msg := range verr.Errors {
				details[k] = msg
			}
			writeError(w, http.StatusUnprocessableEntity, CodeValidationFailed,
				i18n.T(r.Context(), "Some settings could not be reset."), "", details)
			return
		}
		s.log.Error("resetting settings failed", "error", err)
		writeError(w, http.StatusInternalServerError, CodeInternal,
			i18n.T(r.Context(), "The settings could not be reset."), "", nil)
		return
	}

	s.auditSettingChange(w, r, user.UserID, map[string]any{"reset": req.Keys}, changed, start)
}

// auditSettingChange records the change and returns the resulting state, plus
// the keys whose new value needs a restart to take effect. Nothing in the
// current schema does, but the frontend reads the flag generically so a future
// setting that does will surface without a frontend change.
func (s *Server) auditSettingChange(w http.ResponseWriter, r *http.Request, userID int64, request any, changed []string, start time.Time) {
	restartRequired := make([]string, 0)
	for _, key := range changed {
		if def, ok := settings.Lookup(key); ok && def.RestartRequired {
			restartRequired = append(restartRequired, key)
		}
	}

	s.audit.Write(r.Context(), audit.Entry{
		ActionID: model.AuditActionSettingUpdate, UserID: &userID,
		TargetType: "AppSetting", TargetID: strings.Join(changed, ","),
		Request:   request,
		IsSuccess: true, Duration: time.Since(start), ClientIP: ClientIP(r),
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"settings":         s.settings.All(),
		"changed":          changed,
		"restart_required": restartRequired,
	})
}

func itoa(v int64) string { return strconv.FormatInt(v, 10) }

// capitalise upper-cases the first letter of a message so an error string reads
// as a sentence in the API response. Only a leading ASCII lower-case letter is
// changed: a sentence in Persian, or one that opens with the invisible isolate
// around a value, has no case and is returned exactly as it is.
func capitalise(s string) string {
	if s == "" || s[0] < 'a' || s[0] > 'z' {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
