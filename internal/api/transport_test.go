package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPanelAPIRequiresSecureTransportForRemotePeers(t *testing.T) {
	h := newHarness(t, testWebPath)
	h.cfg.DevMode = false

	request := httptest.NewRequest(http.MethodGet, h.api("/not-an-endpoint"), nil)
	request.RemoteAddr = "198.51.100.27:43120"
	response := httptest.NewRecorder()
	h.server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusUpgradeRequired {
		t.Fatalf("remote cleartext API status = %d, want %d", response.Code, http.StatusUpgradeRequired)
	}

	if !strings.Contains(response.Body.String(), CodeHTTPSRequired) {
		t.Fatalf("remote cleartext API response = %q, want %s error", response.Body.String(), CodeHTTPSRequired)
	}

	request = httptest.NewRequest(http.MethodGet, h.api("/not-an-endpoint"), nil)
	request.RemoteAddr = "198.51.100.27:43120"
	request.TLS = &tls.ConnectionState{}
	response = httptest.NewRecorder()
	h.server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Errorf("remote TLS API status = %d, want route-level 404", response.Code)
	}

	if _, err := h.settings.Update(context.Background(),
		map[string]any{"security.trusted_proxies": []any{"198.51.100.27"}}, nil); err != nil {
		t.Fatalf("configuring a trusted HTTPS proxy: %v", err)
	}
	request = httptest.NewRequest(http.MethodGet, h.api("/not-an-endpoint"), nil)
	request.RemoteAddr = "198.51.100.27:43120"
	request.Header.Set("X-Forwarded-Proto", "https")
	response = httptest.NewRecorder()
	h.server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Errorf("trusted HTTPS proxy API status = %d, want route-level 404", response.Code)
	}

	request = httptest.NewRequest(http.MethodGet, h.api("/not-an-endpoint"), nil)
	request.RemoteAddr = "127.0.0.1:43120"
	response = httptest.NewRecorder()
	h.server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Errorf("loopback cleartext API status = %d, want route-level 404", response.Code)
	}
}

func TestRequestLogsDoNotExposeConfiguredWebPath(t *testing.T) {
	h := newHarness(t, testWebPath)
	var logs bytes.Buffer
	h.server.log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))

	request := httptest.NewRequest(http.MethodGet, h.api("/system/health"), nil)
	request.RemoteAddr = "127.0.0.1:43120"
	response := httptest.NewRecorder()
	h.server.Handler().ServeHTTP(response, request)
	if strings.Contains(logs.String(), testWebPath) {
		t.Errorf("request logs expose the configured web path: %s", logs.String())
	}
	if !strings.Contains(logs.String(), "/api/v1/system/health") {
		t.Errorf("request logs omit the useful route path: %s", logs.String())
	}
}
