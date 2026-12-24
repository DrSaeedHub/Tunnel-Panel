package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/drs/gre-panel/internal/update"
)

func TestInstallerMigrationMovesPinnedForkInstallerToLiveAlfa(t *testing.T) {
	got := migrateInstallerConfig(installerConfig{
		ReleaseBase:  DefaultReleaseBase,
		InstallerURL: "https://raw.githubusercontent.com/sageparadax/Tunnel-Panel/11503eee12e95bac9283e28776b478d9fefadda6/scripts/install.sh",
	})
	if got.InstallerURL != update.DefaultInstallerURL {
		t.Fatalf("installer URL = %q, want live alfa URL %q", got.InstallerURL, update.DefaultInstallerURL)
	}
}

// An offline bundle's release base is a path on the machine it was extracted
// to, or a file:// URL pointing at the same thing — either way, a directory
// that will never hold anything newer than what shipped in the bundle. update
// treats both as local and reaches for the real release host instead;
// anything else is assumed to already be a network host.
func TestIsLocalReleaseBase(t *testing.T) {
	local := []string{
		"/root/temp/tunnel-panel-v0.1.0-ubuntu24.04-amd64-bootstrap/dist/release",
		"/opt/bundles/dist/release",
		"file:///root/bundle/dist/release",
	}
	for _, base := range local {
		if !isLocalReleaseBase(base) {
			t.Errorf("isLocalReleaseBase(%q) = false, want true", base)
		}
	}

	remote := []string{
		DefaultReleaseBase,
		"https://github.com/profazel/Tunnel-Panel/releases/download",
		"https://example.com/mirror/dist/release",
	}
	for _, base := range remote {
		if isLocalReleaseBase(base) {
			t.Errorf("isLocalReleaseBase(%q) = true, want false", base)
		}
	}
}

func TestReinstallUsesReleaseHostWhenOfflineBundleIsGone(t *testing.T) {
	for _, local := range []string{"/opt/tunnel-panel/dist/release", "file:///opt/tunnel-panel/dist/release"} {
		if got := reinstallReleaseBase(local); got != DefaultReleaseBase {
			t.Errorf("reinstallReleaseBase(%q) = %q, want %q", local, got, DefaultReleaseBase)
		}
	}
	custom := "https://mirror.example.com/releases"
	if got := reinstallReleaseBase(custom); got != custom {
		t.Errorf("reinstallReleaseBase(%q) = %q, want unchanged", custom, got)
	}
}

func TestInstallerEnvironmentCannotBeOverriddenByDuplicateNoMenuValue(t *testing.T) {
	got := replaceEnvironmentValue(
		[]string{"PATH=/usr/bin", "GRE_PANEL_NO_MENU=0", "GRE_PANEL_NO_MENU=maybe"},
		"GRE_PANEL_NO_MENU", "1",
	)
	count := 0
	for _, entry := range got {
		if strings.HasPrefix(entry, "GRE_PANEL_NO_MENU=") {
			count++
			if entry != "GRE_PANEL_NO_MENU=1" {
				t.Errorf("unexpected no-menu environment value %q", entry)
			}
		}
	}
	if count != 1 {
		t.Errorf("found %d GRE_PANEL_NO_MENU values, want exactly one", count)
	}
}

func TestInstallerScriptPrefersFreshCopyAndFallsBackToCache(t *testing.T) {
	cache := filepath.Join(t.TempDir(), "install.sh")
	if err := os.WriteFile(cache, []byte("#!/bin/sh\nold\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	t.Run("fresh", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("#!/bin/sh\nnew\n"))
		}))
		defer server.Close()

		a := &app{err: &bytes.Buffer{}}
		path, cleanup, err := a.installerScriptFromPath(context.Background(), true, server.URL, cache)
		if err != nil {
			t.Fatalf("fetching fresh installer: %v", err)
		}
		defer cleanup()
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(body) != "#!/bin/sh\nnew\n" {
			t.Errorf("installer = %q, want freshly downloaded script", body)
		}
	})

	t.Run("cached fallback", func(t *testing.T) {
		server := httptest.NewServer(http.NotFoundHandler())
		defer server.Close()

		var messages bytes.Buffer
		a := &app{err: &messages}
		path, cleanup, err := a.installerScriptFromPath(context.Background(), true, server.URL, cache)
		if err != nil {
			t.Fatalf("falling back to cached installer: %v", err)
		}
		defer cleanup()
		if path != cache {
			t.Errorf("installer path = %q, want cached %q", path, cache)
		}
		if !bytes.Contains(messages.Bytes(), []byte("using the cached copy")) {
			t.Errorf("fallback was not reported: %s", messages.String())
		}
	})
}

func TestUninstallCLIRemovesItsFilesAndPreservesUnknownSupportFiles(t *testing.T) {
	root := t.TempDir()
	support := filepath.Join(root, "support")
	if err := os.Mkdir(support, 0o700); err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(support, "install.sh")
	env := filepath.Join(support, "cli.env")
	binary := filepath.Join(root, "tnp")
	unrelated := filepath.Join(support, "operator-notes.txt")
	for path, content := range map[string]string{
		cache:     "#!/bin/sh\n",
		env:       "GRE_PANEL_VERSION=v1\n",
		binary:    "binary",
		unrelated: "keep me",
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	removed, err := uninstallCLIPaths(cache, env, support, binary)
	if err != nil {
		t.Fatalf("uninstalling CLI: %v", err)
	}
	if len(removed) != 3 {
		t.Errorf("removed %v, want cached installer, env, and CLI binary", removed)
	}
	if _, err := os.Stat(unrelated); err != nil {
		t.Errorf("unrelated support file was not preserved: %v", err)
	}
	if _, err := os.Stat(binary); !os.IsNotExist(err) {
		t.Errorf("CLI binary still exists or could not be inspected: %v", err)
	}
}

func TestRestoreURLUsesHTTPSWhenConfigured(t *testing.T) {
	a, dbPath := testApp(t)
	seedPanelDatabase(t, dbPath, "operator", "correct horse battery staple")
	env, err := os.OpenFile(a.envPath, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.WriteString("GRE_PANEL_TLS_CERT_FILE=/etc/ssl/panel.crt\nGRE_PANEL_TLS_KEY_FILE=/etc/ssl/panel.key\n"); err != nil {
		env.Close()
		t.Fatal(err)
	}
	if err := env.Close(); err != nil {
		t.Fatal(err)
	}

	got := a.restoreURL(context.Background())
	if !strings.HasPrefix(got, "https://") || !strings.HasSuffix(got, ":18443/abc123/restore") {
		t.Errorf("restore URL = %q, want HTTPS and the configured port/path", got)
	}
}

func TestMigrateInstallerConfigUsesThisRepositoryForPreviousSources(t *testing.T) {
	legacy := migrateInstallerConfig(installerConfig{
		ReleaseBase:  "https://github.com/drs/gre-panel/releases/download",
		InstallerURL: "https://raw.githubusercontent.com/drs/gre-panel/main/scripts/install.sh",
		Version:      "v0.1.0",
	})
	if legacy.ReleaseBase != DefaultReleaseBase || legacy.InstallerURL != DefaultInstallerURL {
		t.Errorf("legacy config = %+v, want this repository's release and installer URLs", legacy)
	}
	if legacy.Version != "v0.1.0" {
		t.Errorf("migration changed installed version to %q", legacy.Version)
	}

	previousFork := installerConfig{
		ReleaseBase:  "https://github.com/AirShark/Tunnel-Panel/releases/download",
		InstallerURL: "https://raw.githubusercontent.com/AirShark/Tunnel-Panel/main/scripts/install.sh",
		Version:      "v0.2.0",
	}
	if got := migrateInstallerConfig(previousFork); got.ReleaseBase != DefaultReleaseBase ||
		got.InstallerURL != DefaultInstallerURL {
		t.Errorf("previous fork config = %+v, want this repository's release and installer URLs", got)
	}

	formerSource := installerConfig{
		ReleaseBase:  "https://github.com/Shellgate/Tunnel-Panel/releases/download",
		InstallerURL: "https://raw.githubusercontent.com/Shellgate/Tunnel-Panel/alfa/scripts/install.sh",
		Version:      "v0.2.1",
	}
	if got := migrateInstallerConfig(formerSource); got.ReleaseBase != DefaultReleaseBase ||
		got.InstallerURL != DefaultInstallerURL {
		t.Errorf("former source config = %+v, want this repository's release and installer URLs", got)
	}

	olderFork := installerConfig{
		ReleaseBase:  "https://github.com/sageparadax/Tunnel-Panel/releases/download",
		InstallerURL: "https://raw.githubusercontent.com/sageparadax/Tunnel-Panel/alfa/scripts/install.sh",
		Version:      "v0.2.15",
	}
	if got := migrateInstallerConfig(olderFork); got.ReleaseBase != DefaultReleaseBase ||
		got.InstallerURL != DefaultInstallerURL {
		t.Errorf("older fork config = %+v, want this repository's release and installer URLs", got)
	}

	custom := installerConfig{
		ReleaseBase:  "https://mirror.example.com/releases",
		InstallerURL: "https://mirror.example.com/scripts/install.sh",
		Version:      "v0.2.0",
	}
	if got := migrateInstallerConfig(custom); got != custom {
		t.Errorf("custom source config changed: got %+v, want %+v", got, custom)
	}
}
