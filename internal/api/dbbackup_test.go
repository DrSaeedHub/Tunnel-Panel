package api

import (
	"bytes"
	"context"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/sageparadax/Tunnel-Panel/internal/backup"
	"github.com/sageparadax/Tunnel-Panel/internal/db"
	"github.com/sageparadax/Tunnel-Panel/internal/model"
)

// TestMalformedMultipartUploadIsABadRequest covers CR-045: only an upload that
// exceeds the size limit is a 413; a body that is not multipart at all is 400.
func TestMalformedMultipartUploadIsABadRequest(t *testing.T) {
	s := &Server{}
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("not a multipart body"))
	req.Header.Set("Content-Type", "multipart/form-data")
	rec := httptest.NewRecorder()

	s.handleRestoreUpload(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("a malformed multipart upload = %d, want 400\nbody: %s", rec.Code, rec.Body.String())
	}
}

// TestRestoreIsExclusiveAndStatusIsSafeToPoll covers CR-008: a second restore is
// refused while one is running, and polling the status cannot race the pointer
// or the state it reads.
func TestRestoreIsExclusiveAndStatusIsSafeToPoll(t *testing.T) {
	s := &Server{}

	first, ok := s.beginRestore()
	if !ok {
		t.Fatal("the first restore was refused")
	}
	if _, ok := s.beginRestore(); ok {
		t.Fatal("a second restore was allowed to start while one was running")
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				rec := httptest.NewRecorder()
				s.handleRestoreStatus(rec, httptest.NewRequest(http.MethodGet, "/", nil))
				if rec.Code != http.StatusOK {
					t.Errorf("status while a restore runs = %d, want 200", rec.Code)
					return
				}
			}
		}()
	}

	first.set(stageInstalling, "installing")
	first.mu.Lock()
	first.Counts = backup.Counts{Users: 3, Tunnels: 4, Routes: 5}
	first.mu.Unlock()
	first.set(stageDone, "done")
	wg.Wait()

	s.endRestore()
	if _, ok := s.beginRestore(); !ok {
		t.Fatal("a restore could not start after the previous one finished")
	}
	s.endRestore()

	// The HTTP endpoint refuses a concurrent upload rather than writing a
	// second file over the one already being installed.
	if _, ok := s.beginRestore(); !ok {
		t.Fatal("the restore slot was not free")
	}
	rec := httptest.NewRecorder()
	s.handleRestoreUpload(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader("")))
	if rec.Code != http.StatusConflict {
		t.Fatalf("a concurrent restore = %d, want 409\nbody: %s", rec.Code, rec.Body.String())
	}
	s.endRestore()
}

// TestRestoreWithoutAutomaticRestartRefusesToReportSuccess covers CR-004 and
// A3-003: installing the file is not the same as serving it. Without a restart
// the open connections still read the old database, so the handler must answer
// with a refusal that tells the operator to restart, never "restored": true.
//
// The restore's audit entry must land in the database that will be served after
// that restart, not in the .previous copy the running process still holds.
func TestRestoreWithoutAutomaticRestartRefusesToReportSuccess(t *testing.T) {
	h := newHarness(t, testWebPath)
	ctx := context.Background()

	// The uploaded file must be a database this panel could actually restore,
	// which Verify defines as one with an operator account.
	if rec := h.do(t, http.MethodPost, h.api("/auth/setup"),
		map[string]string{"username": testUser, "password": testPassword}); rec.Code != http.StatusCreated {
		t.Fatalf("POST /auth/setup = %d\nbody: %s", rec.Code, rec.Body.String())
	}

	snapshot := filepath.Join(t.TempDir(), "restore.db")
	if _, err := backup.Snapshot(ctx, h.db, snapshot); err != nil {
		t.Fatalf("taking the snapshot to upload failed: %v", err)
	}
	// Release the live database first: Windows refuses to rename an open
	// SQLite file, and what is under test is the response and the placement of
	// the audit entry, not file locking.
	if err := h.db.Close(); err != nil {
		t.Fatalf("closing the harness database failed: %v", err)
	}

	f, err := os.Open(snapshot)
	if err != nil {
		t.Fatalf("opening the snapshot failed: %v", err)
	}
	defer f.Close() //nolint:errcheck // read-only

	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("file", "panel.db")
	if err != nil {
		t.Fatalf("building the multipart body failed: %v", err)
	}
	if _, err := io.Copy(part, f); err != nil {
		t.Fatalf("copying the snapshot into the body failed: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("closing the multipart writer failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, h.api("/system/restore"), &body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	rec := httptest.NewRecorder()

	h.server.handleRestoreUpload(rec, req)

	if rec.Code != http.StatusConflict {
		t.Fatalf("a restore that cannot restart the panel = %d, want 409\nbody: %s",
			rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `"restored":true`) {
		t.Error("the response claims the restore succeeded although the panel still serves the old database")
	}
	env := decodeError(t, rec)
	if env.Error.Code != CodeConflict {
		t.Errorf("error code = %q, want %q", env.Error.Code, CodeConflict)
	}
	if required, ok := env.Error.Details["restart_required"].(bool); !ok || !required {
		t.Errorf("restart_required detail = %#v, want true", env.Error.Details["restart_required"])
	}
	status := h.server.restoreStatus(ctx)
	if status["stage"] != string(stageRestartRequired) {
		t.Fatalf("restore status stage = %v, want %q", status["stage"], stageRestartRequired)
	}

	// The install itself did happen, and the replaced database is kept.
	if _, err := os.Stat(h.cfg.DBPath); err != nil {
		t.Fatalf("the restored database is not at the live path: %v", err)
	}
	if _, err := os.Stat(h.cfg.DBPath + ".previous"); err != nil {
		t.Errorf("the replaced database was not kept as .previous: %v", err)
	}

	// The audit entry must be in the restored database, which is the one the
	// next start will open.
	restored, err := db.Open(ctx, h.cfg.DBPath)
	if err != nil {
		t.Fatalf("opening the restored database failed: %v", err)
	}
	defer restored.Close() //nolint:errcheck // test only
	var audits int
	if err := restored.Read.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM AuditLog WHERE AuditActionID = ?`,
		model.AuditActionDatabaseRestore).Scan(&audits); err != nil {
		t.Fatalf("counting restore audit entries failed: %v", err)
	}
	if audits != 1 {
		t.Errorf("restore audit entries in the restored database = %d, want 1", audits)
	}
}

// restoreUpload builds a multipart body with one file part carrying content.
func restoreUpload(t *testing.T, content []byte) (*bytes.Buffer, string) {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("file", "panel.db")
	if err != nil {
		t.Fatalf("building the multipart body failed: %v", err)
	}
	if _, err := part.Write(content); err != nil {
		t.Fatalf("writing the multipart part failed: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("closing the multipart writer failed: %v", err)
	}
	return &body, writer.FormDataContentType()
}

// TestRestoreServerSideFailureIsA5xx covers A3-009: a failure the server
// caused — here a staging file it cannot create — is an internal error, not a
// 422 that tells the operator to try a different file.
func TestRestoreServerSideFailureIsA5xx(t *testing.T) {
	s := &Server{db: &db.DB{Path: filepath.Join(t.TempDir(), "missing", "panel.db")}}

	body, contentType := restoreUpload(t, []byte("any bytes"))
	req := httptest.NewRequest(http.MethodPost, "/", body)
	req.Header.Set("Content-Type", contentType)
	rec := httptest.NewRecorder()

	s.handleRestoreUpload(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("a restore the server cannot stage = %d, want 500\nbody: %s", rec.Code, rec.Body.String())
	}
	if env := decodeError(t, rec); env.Error.Code != CodeInternal {
		t.Errorf("error code = %q, want %q", env.Error.Code, CodeInternal)
	}
}

// TestRestoreUnacceptableFileStaysAValidationError covers the other half of
// A3-009: a file refused on its content — here one that is not a SQLite
// database — is still 422 VALIDATION_FAILED.
func TestRestoreUnacceptableFileStaysAValidationError(t *testing.T) {
	s := &Server{db: &db.DB{Path: filepath.Join(t.TempDir(), "panel.db")}}

	body, contentType := restoreUpload(t, []byte("not a database at all"))
	req := httptest.NewRequest(http.MethodPost, "/", body)
	req.Header.Set("Content-Type", contentType)
	rec := httptest.NewRecorder()

	s.handleRestoreUpload(rec, req)

	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("an unacceptable upload = %d, want 422\nbody: %s", rec.Code, rec.Body.String())
	}
	if env := decodeError(t, rec); env.Error.Code != CodeValidationFailed {
		t.Errorf("error code = %q, want %q", env.Error.Code, CodeValidationFailed)
	}
}
