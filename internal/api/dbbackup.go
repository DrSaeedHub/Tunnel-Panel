package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/sageparadax/Tunnel-Panel/internal/audit"
	"github.com/sageparadax/Tunnel-Panel/internal/backup"
	"github.com/sageparadax/Tunnel-Panel/internal/db"
	"github.com/sageparadax/Tunnel-Panel/internal/i18n"
	"github.com/sageparadax/Tunnel-Panel/internal/model"
)

// maxUploadBytes bounds a restore upload. The database is a few hundred
// kilobytes on a busy host; 256 MiB is far above anything real and still stops
// a stranger filling the disk through one endpoint.
const maxUploadBytes = 256 << 20

type backupLinkResponse struct {
	URL string `json:"url"`
	// Path is the URL without the origin, for a caller that knows where the
	// panel is better than the panel does — behind a proxy, the Host header is
	// the only clue it has, and it can be wrong.
	Path       string `json:"path"`
	ExpiresAt  string `json:"expires_at"`
	ExpiresIn  int    `json:"expires_in_seconds"`
	Downloads  int    `json:"downloads"`
	Reused     bool   `json:"reused"`
	WindowSecs int    `json:"window_seconds"`
	Warning    string `json:"warning"`
}

// handleBackupLink issues the download link, or returns the live one.
//
// Asking twice inside the window gives back the same link. Minting a second
// would leave the first working until it expired, so every extra look would
// widen the set of URLs that can read the database — the opposite of what a
// time limit is for.
func (s *Server) handleBackupLink(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	before, liveErr := backup.Live(r.Context(), s.db, now)
	reused := liveErr == nil

	grant, err := backup.Issue(r.Context(), s.db, userIDOf(r), now)
	if err != nil {
		s.writeDomainError(w, r, err)
		return
	}

	// A reused grant cannot show its token: only the hash was kept, which is
	// the point. The caller is told the link is already out and when it lapses,
	// and can revoke it to get a new one.
	if reused && grant.Token == "" {
		writeJSON(w, http.StatusOK, backupLinkResponse{
			ExpiresAt:  model.FormatTime(before.ExpiresAt),
			ExpiresIn:  int(before.Remaining().Seconds()),
			Downloads:  before.Downloads,
			Reused:     true,
			WindowSecs: int(backup.Window.Seconds()),
			Warning: i18n.T(r.Context(), "A link is already out and this is the same one. The token is "+
				"not stored, so it cannot be shown again; revoke it to issue a new link."),
		})
		return
	}

	// Live could not be read, yet Issue still found the live grant — Issue's
	// own read succeeded, so the link is out, but only its hash is kept and
	// `before` is unknown. Answering an empty-token URL would hand out a link
	// that cannot work (A3-007); a transient read failure is the caller's cue
	// to retry.
	if grant.Token == "" {
		writeError(w, http.StatusServiceUnavailable, CodeUnavailable,
			i18n.T(r.Context(), "The state of the backup link could not be read; try again in a moment."), "", nil)
		return
	}

	path := s.backupPath(grant.Token)
	writeJSON(w, http.StatusOK, backupLinkResponse{
		URL:        s.absoluteURL(r, path),
		Path:       path,
		ExpiresAt:  model.FormatTime(grant.ExpiresAt),
		ExpiresIn:  int(grant.Remaining().Seconds()),
		Downloads:  grant.Downloads,
		Reused:     false,
		WindowSecs: int(backup.Window.Seconds()),
		Warning: i18n.T(r.Context(), "This file contains every operator password hash and the panel's "+
			"signing key. Anyone with this link can download it until it expires."),
	})
}

func (s *Server) backupPath(token string) string {
	return s.cfg.APIBasePath() + "/system/backup/download?token=" + token
}

// absoluteURL builds a link from the request's own Host, which is the only
// thing the panel knows about how it was reached.
func (s *Server) absoluteURL(r *http.Request, path string) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if forwarded := r.Header.Get("X-Forwarded-Proto"); forwarded != "" {
		scheme = forwarded
	}
	return scheme + "://" + r.Host + path
}

// handleBackupRevoke ends every live link.
func (s *Server) handleBackupRevoke(w http.ResponseWriter, r *http.Request) {
	n, err := backup.Revoke(r.Context(), s.db, time.Now())
	if err != nil {
		s.writeDomainError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": n})
}

// handleBackupDownload streams the database to a holder of the token.
//
// This is the one route that answers without a session, because a link that
// needed a login would not be a link. The token is the whole authorisation, it
// is 256 bits, and it stops working when the window closes.
func (s *Server) handleBackupDownload(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	grant, err := backup.Redeem(r.Context(), s.db, token, time.Now())
	if err != nil {
		// One answer for a wrong token and an expired one. Distinguishing them
		// tells somebody guessing that they guessed a real token.
		writeError(w, http.StatusNotFound, CodeNotFound,
			i18n.T(r.Context(), "That download link is not valid. It may have expired."), "", nil)
		return
	}

	dir, err := os.MkdirTemp("", "gre-panel-backup-")
	if err != nil {
		s.writeDomainError(w, r, err)
		return
	}
	defer os.RemoveAll(dir) //nolint:errcheck // best effort

	snapshot := filepath.Join(dir, "panel.db")
	size, err := backup.Snapshot(r.Context(), s.db, snapshot)
	if err != nil {
		s.writeDomainError(w, r, err)
		return
	}

	name := fmt.Sprintf("gre-panel-%s.db", time.Now().UTC().Format("20060102-150405"))
	w.Header().Set("Content-Type", "application/vnd.sqlite3")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Content-Length", fmt.Sprintf("%d", size))
	// A backup is not something a proxy or browser should keep a copy of.
	w.Header().Set("Cache-Control", "no-store, private")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	f, err := os.Open(snapshot)
	if err != nil {
		s.writeDomainError(w, r, err)
		return
	}
	defer f.Close() //nolint:errcheck // read-only

	s.writeAudit(r, model.AuditActionDatabaseDownload, "BackupGrant",
		fmt.Sprintf("%d", grant.ID), map[string]any{
			"download_number": grant.Downloads,
			"size_bytes":      size,
			"actor":           "link",
		})
	http.ServeContent(w, r, name, time.Now(), f)
}

// ---------------------------------------------------------------- restore

// restoreStage is where a restore has got to. The upload is measured by the
// browser; everything after it is only visible from here, and a restore that
// shows nothing between "uploaded" and "the panel came back" looks like a hang
// at the exact moment an operator is most worried.
type restoreStage string

const (
	stageVerifying       restoreStage = "verifying"
	stageInstalling      restoreStage = "installing"
	stageRestarting      restoreStage = "restarting"
	stageRestartRequired restoreStage = "restart_required"
	stageDone            restoreStage = "done"
	stageFailed          restoreStage = "failed"
)

type restoreState struct {
	mu    sync.Mutex
	Stage restoreStage
	// Message is a stage's English, marked for translation and said in the
	// language of whoever polls, or a failure already said in the uploader's.
	Message  string
	Counts   backup.Counts
	Started  time.Time
	Finished time.Time
	Err      string
}

func (rs *restoreState) set(stage restoreStage, message string) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.Stage = stage
	rs.Message = message
	if stage == stageDone || stage == stageFailed || stage == stageRestartRequired {
		rs.Finished = time.Now()
	}
}

func (rs *restoreState) snapshot(ctx context.Context) map[string]any {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	out := map[string]any{
		"stage":   string(rs.Stage),
		"message": i18n.Tr(ctx, rs.Message),
		"counts":  rs.Counts,
	}
	if rs.Err != "" {
		out["error"] = rs.Err
	}
	return out
}

// handleRestoreStatus reports the last restore's progress.
//
// It is deliberately a poll rather than a stream: the last stage is the panel
// restarting, which ends every connection it has, so a stream would die exactly
// when the answer mattered. A poll simply fails and is retried, and the client
// then watches for the panel to answer again.
func (s *Server) handleRestoreStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.restoreStatus(r.Context()))
}

// beginRestore claims the single restore slot. A second request is refused
// rather than allowed to write a different upload over the database the first
// one is installing.
func (s *Server) beginRestore() (*restoreState, bool) {
	s.restoreMu.Lock()
	defer s.restoreMu.Unlock()
	if s.restoreActive {
		return nil, false
	}
	state := &restoreState{Stage: stageVerifying, Started: time.Now(),
		Message: i18n.N("Checking the uploaded file.")}
	s.restoreState = state
	s.restoreActive = true
	return state, true
}

func (s *Server) endRestore() {
	s.restoreMu.Lock()
	s.restoreActive = false
	s.restoreMu.Unlock()
}

// restoreStatus reads the pointer under the same lock that the upload handler
// writes it with, so a poll cannot race a restore starting or finishing.
func (s *Server) restoreStatus(ctx context.Context) map[string]any {
	s.restoreMu.Lock()
	state := s.restoreState
	s.restoreMu.Unlock()
	if state == nil {
		return map[string]any{"stage": "idle"}
	}
	return state.snapshot(ctx)
}

// handleRestoreUpload takes a .db file and puts it in place of the live one.
//
// Authenticated, unlike the download. A download needs a link somebody can
// paste; an upload replaces every account in the panel, so anyone who could
// call it unauthenticated could take the panel over by uploading a database
// with their own account in it.
func (s *Server) handleRestoreUpload(w http.ResponseWriter, r *http.Request) {
	state, ok := s.beginRestore()
	if !ok {
		writeError(w, http.StatusConflict, CodeConflict,
			i18n.T(r.Context(), "A database restore is already in progress."), "file", nil)
		return
	}
	defer s.endRestore()

	r.Body = http.MaxBytesReader(w, r.Body, maxUploadBytes)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			state.set(stageFailed, i18n.N("The upload could not be read; it may be larger than the limit."))
			writeError(w, http.StatusRequestEntityTooLarge, CodeValidationFailed,
				i18n.T(r.Context(), "The upload could not be read; it may be larger than the limit."), "file", nil)
			return
		}
		state.set(stageFailed, i18n.N("The upload is not a valid multipart form."))
		writeError(w, http.StatusBadRequest, CodeInvalidRequest,
			i18n.T(r.Context(), "The upload is not a valid multipart form."), "file", nil)
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		state.set(stageFailed, i18n.N("The upload named no database file."))
		writeError(w, http.StatusUnprocessableEntity, CodeValidationFailed,
			i18n.T(r.Context(), "Attach the database file as the field named 'file'."), "file", nil)
		return
	}
	defer file.Close() //nolint:errcheck // read-only

	// The upload lands beside the live database rather than in /tmp, so the
	// install is a rename within one filesystem and cannot half-copy. The
	// temporary name is unique, so a second upload can never mix its bytes
	// into the file the first one is verifying even if it slips past the slot.
	dir := filepath.Dir(s.db.Path)
	dst, err := os.CreateTemp(dir, "restore-upload-*.db")
	if err != nil {
		state.failWith(w, r, s, http.StatusInternalServerError, CodeInternal,
			i18n.T(r.Context(), "The upload could not be written: %v", err), "")
		return
	}
	staged := dst.Name()
	if _, err := copyInto(dst, file); err != nil {
		dst.Close() //nolint:errcheck // the write already failed
		os.Remove(staged)
		state.failWith(w, r, s, http.StatusInternalServerError, CodeInternal,
			i18n.T(r.Context(), "The upload did not finish: %v", err), "")
		return
	}
	if err := dst.Sync(); err != nil {
		dst.Close() //nolint:errcheck // the write already failed
		os.Remove(staged)
		state.failWith(w, r, s, http.StatusInternalServerError, CodeInternal,
			i18n.T(r.Context(), "The upload could not be completed: %v", err), "")
		return
	}
	if err := dst.Close(); err != nil {
		os.Remove(staged)
		state.failWith(w, r, s, http.StatusInternalServerError, CodeInternal,
			i18n.T(r.Context(), "The upload could not be completed: %v", err), "")
		return
	}

	if err := backup.Verify(r.Context(), staged); err != nil {
		os.Remove(staged)
		state.fail(w, r, s, err.Error())
		return
	}
	counts, err := backup.Describe(r.Context(), staged)
	if err != nil {
		os.Remove(staged)
		state.fail(w, r, s, err.Error())
		return
	}
	state.mu.Lock()
	state.Counts = counts
	state.mu.Unlock()

	state.set(stageInstalling, i18n.N("Putting the database in place."))
	if err := backup.Install(s.db.Path, staged); err != nil {
		os.Remove(staged)
		state.failWith(w, r, s, http.StatusInternalServerError, CodeInternal, err.Error(), "")
		return
	}

	s.writeRestoreAudit(r, map[string]any{
		"filename": header.Filename,
		"users":    counts.Users, "tunnels": counts.Tunnels, "routes": counts.Routes,
	})

	// Installing the file is not the same as serving it: the open pools still
	// point at the inode that was just moved aside. Unless the process is going
	// to restart — which is what reopens the database — the restore has not
	// taken effect and must not be reported as successful (CR-004, A3-003).
	restarting := s.underSystemd && s.restart != nil
	if !restarting {
		state.set(stageRestartRequired, i18n.N("Restart the panel to load the restored database."))
		writeError(w, http.StatusConflict, CodeConflict,
			i18n.T(r.Context(), "The restored database is in place, but this panel is still serving "+
				"the old one. Restart the panel to load it; until then the restore has not taken effect."),
			"", map[string]any{"restart_required": true})
		return
	}

	// The answer goes out before the restart, for the same reason the address
	// change does: the connection carrying it is the one the restart breaks.
	state.set(stageRestarting, i18n.N("Restarting the panel to load the restored database."))
	writeJSON(w, http.StatusOK, map[string]any{
		"restored":   true,
		"restarting": true,
		"counts":     counts,
		"detail": i18n.T(r.Context(), "The panel is restarting. Every session is now signed out, "+
			"because the accounts in the restored database are the ones that exist."),
		"url": s.cfg.BasePath(),
	})
	s.restart("a database was restored")
}

// writeRestoreAudit records a completed install in the restored database.
//
// The server's pools still point at the file that was moved aside, so writing
// through s.audit would leave the only record of the restore in .previous, the
// database that is about to stop being served. A short-lived open of the
// restored file puts the entry where the next start will read it (CR-004,
// A3-008).
func (s *Server) writeRestoreAudit(r *http.Request, req map[string]any) {
	if s.audit == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
	defer cancel()

	restored, err := db.Open(ctx, s.db.Path)
	if err != nil {
		s.log.Error("opening the restored database to record the audit entry failed", "error", err)
		return
	}
	defer restored.Close() //nolint:errcheck // short-lived

	entry := audit.Entry{
		ActionID:   model.AuditActionDatabaseRestore,
		TargetType: "Database",
		TargetID:   s.db.Path,
		Request:    req,
		IsSuccess:  true,
		ClientIP:   ClientIP(r),
	}
	if user := UserFromContext(r.Context()); user != nil {
		entry.UserID = &user.UserID
	}
	audit.New(restored, s.log).Write(ctx, entry)
}

func (rs *restoreState) fail(w http.ResponseWriter, r *http.Request, s *Server, message string) {
	rs.failWith(w, r, s, http.StatusUnprocessableEntity, CodeValidationFailed, message, "file")
}

// failWith reports a restore failure under the caller's status and code. The
// operator's mistakes — a file that is not a database the panel can serve —
// stay 422 VALIDATION_FAILED; the server's own IO failures become 5xx, because
// "try a different file" for a disk error is a lie (A3-009).
func (rs *restoreState) failWith(w http.ResponseWriter, r *http.Request, s *Server, status int, code, message, field string) {
	rs.mu.Lock()
	rs.Err = message
	rs.mu.Unlock()
	rs.set(stageFailed, message)
	writeError(w, status, code, message, field, nil)
}

// userIDOf is the acting operator, when there is one. The download route has
// no session by design, so this is nil there.
func userIDOf(r *http.Request) *int64 {
	if user := UserFromContext(r.Context()); user != nil {
		return &user.UserID
	}
	return nil
}

// writeAudit records one of the two database actions. Both are written even
// when the request then fails to reach the operator, because the question
// afterwards is what happened to the database, not what the browser saw.
func (s *Server) writeAudit(r *http.Request, action int64, targetType, targetID string, req map[string]any) {
	if s.audit == nil {
		return
	}
	entry := audit.Entry{
		ActionID:   action,
		TargetType: targetType,
		TargetID:   targetID,
		Request:    req,
		IsSuccess:  true,
		ClientIP:   ClientIP(r),
	}
	if user := UserFromContext(r.Context()); user != nil {
		entry.UserID = &user.UserID
	}
	// A restore ends with the process exiting, so the write must not be
	// cancelled by the request context going away with it.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
	defer cancel()
	s.audit.Write(ctx, entry)
}

// copyInto streams the upload without holding it in memory.
func copyInto(dst *os.File, src io.Reader) (int64, error) {
	return io.Copy(dst, src)
}
