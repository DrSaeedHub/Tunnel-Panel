package main

import (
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
