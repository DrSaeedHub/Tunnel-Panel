package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/drs/gre-panel/internal/backup"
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
