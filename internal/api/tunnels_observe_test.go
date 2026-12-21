package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sageparadax/Tunnel-Panel/internal/link"
	"github.com/sageparadax/Tunnel-Panel/internal/tunnel"
)

type failingListLinks struct {
	link.LinkManager
	err error
}

func (f failingListLinks) List(context.Context) ([]link.Link, error) {
	return nil, f.err
}

// TestTunnelListReportsUnavailableObservation covers CR-048: when the link
// manager cannot read live state, the list is an explicit failure rather than
// a page of tunnels reported as non-existent.
func TestTunnelListReportsUnavailableObservation(t *testing.T) {
	h := newHarness(t, testWebPath)
	service := tunnel.New(tunnel.Deps{
		Repo:  h.repo,
		Links: failingListLinks{err: errors.New("netlink is unavailable")},
	})
	s := &Server{tunnels: service, log: h.server.log}

	rec := httptest.NewRecorder()
	s.handleListTunnels(rec, httptest.NewRequest(http.MethodGet, "/api/v1/tunnels", nil))

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("list with unreadable interface state = %d, want 502\nbody: %s", rec.Code, rec.Body.String())
	}
	var env ErrorEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decoding the error envelope failed: %v", err)
	}
	if env.Error.Code != CodeUnavailable {
		t.Errorf("error code = %q, want %q", env.Error.Code, CodeUnavailable)
	}
}
