package main

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	"github.com/drs/gre-panel/internal/config"
)

func TestSetPublicHostPersistsNormalizedValueWithoutRestartingUnmanagedPanel(t *testing.T) {
	a, _ := testApp(t)
	a.err = &bytes.Buffer{}

	if err := a.setPublicHost(context.Background(), "PANEL.example.test."); err != nil {
		t.Fatalf("setting public host: %v", err)
	}
	env, err := readPanelEnv(a.envPath)
	if err != nil {
		t.Fatal(err)
	}
	if env.PublicHost != "panel.example.test" {
		t.Errorf("public host = %q, want normalized hostname", env.PublicHost)
	}
}

func TestDisablingHTTPSRestoresHTTPIfItWasBlocked(t *testing.T) {
	a, _ := testApp(t)
	a.err = &bytes.Buffer{}
	file, err := os.OpenFile(a.envPath, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString("GRE_PANEL_TLS_CERT_FILE=/old/cert.pem\nGRE_PANEL_TLS_KEY_FILE=/old/key.pem\nGRE_PANEL_HTTP_ENABLED=false\n"); err != nil {
		file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := a.setHTTPS(context.Background(), "", ""); err != nil {
		t.Fatalf("disabling HTTPS: %v", err)
	}
	env, err := readPanelEnv(a.envPath)
	if err != nil {
		t.Fatal(err)
	}
	if env.URLScheme() != "http" || !env.HTTPEnabled {
		t.Errorf("after disabling HTTPS: scheme=%s HTTPEnabled=%v, want http and enabled", env.URLScheme(), env.HTTPEnabled)
	}
}

func TestSetHTTPSRejectsIncompletePairsAndUnsafePaths(t *testing.T) {
	a, _ := testApp(t)
	if err := a.setHTTPS(context.Background(), "/tmp/cert.pem", ""); err == nil {
		t.Fatal("incomplete certificate pair was accepted")
	}
	if err := a.setHTTPS(context.Background(), "cert.pem", "key.pem"); err == nil ||
		!strings.Contains(err.Error(), "must be absolute") {
		t.Errorf("relative TLS paths error = %v, want absolute path validation", err)
	}
	get := config.EnvFileGetenv(a.envPath, nil)
	if got := get(config.EnvTLSCertFile); got != "" {
		t.Errorf("invalid HTTPS request changed certificate path to %q", got)
	}
}
