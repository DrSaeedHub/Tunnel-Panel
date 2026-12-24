package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// An IPv6 address must wear brackets in a URL, or the port reads as part of
// the address and the link cannot be pasted anywhere.
func TestThePanelHostBracketsAnIPv6Address(t *testing.T) {
	for host, want := range map[string]string{
		"192.168.1.10":             "192.168.1.10",
		"fe80::1":                  "[fe80::1]",
		"::1":                      "[::1]",
		"2001:db8::8a2e:370:7334":  "[2001:db8::8a2e:370:7334]",
		"::ffff:10.0.0.5":          "[::ffff:10.0.0.5]",
	} {
		if got := hostInURL(host); got != want {
			t.Errorf("hostInURL(%q) = %q, want %q", host, got, want)
		}
	}
}

// The copy must land complete and alone: the destination is created or cut
// back to nothing first, and every byte of the source arrives, in whatever
// order the caller copies several files.
func TestCopyPathCopiesTheWholeFileIntoAnEmptyDestination(t *testing.T) {
	dir := t.TempDir()
	from := filepath.Join(dir, "panel.db")
	to := filepath.Join(dir, "panel.db.incoming")

	data := bytes.Repeat([]byte("gre-panel-backup-chunk-"), 300000)
	if err := os.WriteFile(from, data, 0o600); err != nil {
		t.Fatalf("writing the source: %v", err)
	}
	if err := os.WriteFile(to, []byte("stale bytes that must not survive"), 0o600); err != nil {
		t.Fatalf("writing the destination: %v", err)
	}

	if err := copyPath(from, to); err != nil {
		t.Fatalf("copying: %v", err)
	}
	copied, err := os.ReadFile(to)
	if err != nil {
		t.Fatalf("reading the copy: %v", err)
	}
	if !bytes.Equal(copied, data) {
		t.Errorf("the copy holds %d bytes against %d in the source", len(copied), len(data))
	}
}

// A missing source is an error, not an empty file where the database should be.
func TestCopyPathRefusesAMissingSource(t *testing.T) {
	dir := t.TempDir()
	err := copyPath(filepath.Join(dir, "absent.db"), filepath.Join(dir, "out.db"))
	if err == nil {
		t.Fatal("copying a missing source succeeded")
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("error = %v, want it to wrap not-a-directory-exists", err)
	}
}

// The restore must put the panel back the way it found it: a panel that was
// running gets started, and one that was stopped before the restore is left
// alone rather than started behind the operator's back.
func TestRestoreLeavesAStoppedPanelStopped(t *testing.T) {
	if restoreShouldStartPanel(false) {
		t.Error("a panel that was stopped before the restore would be started")
	}
	if !restoreShouldStartPanel(true) {
		t.Error("a panel that was running before the restore would not be restarted")
	}
}
