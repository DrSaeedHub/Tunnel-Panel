package backup

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/drs/gre-panel/internal/db"
)

// TestInstallKeepsTheReplacedDatabaseAsPrevious is the success path the rollback
// test contrasts with: the replaced database is kept beside the live one rather
// than deleted.
func TestInstallKeepsTheReplacedDatabaseAsPrevious(t *testing.T) {
	dir := t.TempDir()
	live := filepath.Join(dir, "panel.db")
	original := []byte("the database that was being served")
	uploaded := filepath.Join(dir, "upload.db")
	replacement := []byte("the database that was just restored")
	if err := os.WriteFile(live, original, 0o600); err != nil {
		t.Fatalf("writing the live database failed: %v", err)
	}
	if err := os.WriteFile(uploaded, replacement, 0o600); err != nil {
		t.Fatalf("writing the uploaded database failed: %v", err)
	}

	if err := Install(live, uploaded); err != nil {
		t.Fatalf("Install returned an unexpected error: %v", err)
	}
	got, err := os.ReadFile(live)
	if err != nil {
		t.Fatalf("reading the installed database failed: %v", err)
	}
	if !bytes.Equal(got, replacement) {
		t.Errorf("the live database was not replaced")
	}
	previous, err := os.ReadFile(live + ".previous")
	if err != nil {
		t.Fatalf("reading the previous database failed: %v", err)
	}
	if !bytes.Equal(previous, original) {
		t.Errorf("the replaced database was not kept as .previous")
	}
}

// TestInstallRollsBackWhenTheSwapFails covers A3-001: once the live database has
// been moved aside, a failure must put it back. Otherwise the panel is left
// with no database at the live path and the next start silently creates an
// empty one.
func TestInstallRollsBackWhenTheSwapFails(t *testing.T) {
	dir := t.TempDir()
	live := filepath.Join(dir, "panel.db")
	original := []byte("the database that must survive the failed restore")
	uploaded := filepath.Join(dir, "upload.db")
	if err := os.WriteFile(live, original, 0o600); err != nil {
		t.Fatalf("writing the live database failed: %v", err)
	}
	if err := os.WriteFile(uploaded, []byte("the replacement"), 0o600); err != nil {
		t.Fatalf("writing the uploaded database failed: %v", err)
	}

	err := install(live, uploaded, func(string, os.FileMode) error {
		return errors.New("injected chmod failure")
	})
	if err == nil {
		t.Fatal("Install reported success although the swap could not finish")
	}
	if !strings.Contains(err.Error(), "setting permissions") {
		t.Fatalf("Install failed for an unexpected reason: %v", err)
	}

	got, readErr := os.ReadFile(live)
	if readErr != nil {
		t.Fatalf("the live database was not put back after the failed swap: %v", readErr)
	}
	if !bytes.Equal(got, original) {
		t.Errorf("the live database was not restored to its original contents")
	}
	if _, statErr := os.Stat(live + ".previous"); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("the previous database was left at .previous instead of being put back: %v", statErr)
	}
}

func TestInstallFailurePreservesAnExistingRecoveryCopy(t *testing.T) {
	dir := t.TempDir()
	live := filepath.Join(dir, "panel.db")
	previous := live + ".previous"
	uploaded := filepath.Join(dir, "upload.db")
	for path, value := range map[string]string{
		live:              "live database",
		previous:          "older recovery database",
		previous + "-wal": "older recovery WAL",
		uploaded:          "replacement",
	} {
		if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
			t.Fatalf("writing %s failed: %v", path, err)
		}
	}

	if err := install(live, uploaded, func(string, os.FileMode) error {
		return errors.New("injected chmod failure")
	}); err == nil {
		t.Fatal("Install succeeded despite injected chmod failure")
	}

	for path, want := range map[string]string{
		live:              "live database",
		previous:          "older recovery database",
		previous + "-wal": "older recovery WAL",
	} {
		got, err := os.ReadFile(path)
		if err != nil || string(got) != want {
			t.Errorf("%s after rollback = %q, err=%v; want %q", path, got, err, want)
		}
	}
}

func TestInstallRollbackRestoresCommittedWAL(t *testing.T) {
	dir := t.TempDir()
	live := filepath.Join(dir, "panel.db")
	database, err := db.Open(context.Background(), live)
	if err != nil {
		t.Fatalf("opening the live database failed: %v", err)
	}
	if _, err := database.Write.Exec(`CREATE TABLE preserved (value TEXT)`); err != nil {
		t.Fatalf("creating the live table failed: %v", err)
	}
	if _, err := database.Write.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatalf("checkpointing the initial schema failed: %v", err)
	}
	if _, err := database.Write.Exec(`INSERT INTO preserved (value) VALUES ('committed in wal')`); err != nil {
		t.Fatalf("committing the live row failed: %v", err)
	}
	walInfo, err := os.Stat(live + "-wal")
	if err != nil || walInfo.Size() == 0 {
		database.Close() //nolint:errcheck // fail below
		t.Fatalf("expected committed data to remain in a non-empty WAL, info=%v err=%v", walInfo, err)
	}
	if err := database.Close(); err != nil {
		t.Fatalf("closing the live database failed: %v", err)
	}

	uploaded := filepath.Join(dir, "upload.db")
	if err := os.WriteFile(uploaded, []byte("replacement database"), 0o600); err != nil {
		t.Fatalf("writing replacement database failed: %v", err)
	}

	if err := install(live, uploaded, func(string, os.FileMode) error {
		return errors.New("injected chmod failure")
	}); err == nil {
		t.Fatal("Install succeeded although chmod was forced to fail")
	}

	rolledBack, err := db.Open(context.Background(), live)
	if err != nil {
		t.Fatalf("opening the rolled-back database failed: %v", err)
	}
	defer rolledBack.Close() //nolint:errcheck // test fixture
	var got string
	if err := rolledBack.Read.QueryRow(`SELECT value FROM preserved`).Scan(&got); err != nil {
		t.Fatalf("reading the row committed in the original WAL failed: %v", err)
	}
	if got != "committed in wal" {
		t.Fatalf("restored row = %q, want committed WAL data", got)
	}
	if _, err := os.Stat(live + ".previous-wal"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("WAL sidecar was left at its recovery path: %v", err)
	}
}

func TestInstallPreservesSidecarsOnSuccessAsPrevious(t *testing.T) {
	dir := t.TempDir()
	live := filepath.Join(dir, "panel.db")
	for path, content := range map[string]string{
		live: "main database", live + "-wal": "wal bytes", live + "-shm": "shm bytes",
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatalf("writing %s failed: %v", path, err)
		}
	}
	uploaded := filepath.Join(dir, "upload.db")
	if err := os.WriteFile(uploaded, []byte("replacement"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Install(live, uploaded); err != nil {
		t.Fatalf("Install failed: %v", err)
	}
	for original, previous := range map[string]string{
		live: "panel.db.previous", live + "-wal": "panel.db.previous-wal", live + "-shm": "panel.db.previous-shm",
	} {
		got, err := os.ReadFile(filepath.Join(dir, previous))
		if err != nil || string(got) == "" {
			t.Errorf("previous sidecar %s was not retained: value=%q error=%v", original, got, err)
		}
	}
}

func TestInstallFailureWithoutPreviousDatabaseRemovesPartialReplacement(t *testing.T) {
	dir := t.TempDir()
	live := filepath.Join(dir, "panel.db")
	uploaded := filepath.Join(dir, "upload.db")
	if err := os.WriteFile(uploaded, []byte("replacement"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := install(live, uploaded, func(string, os.FileMode) error {
		return errors.New("injected chmod failure")
	})
	if err == nil {
		t.Fatal("Install succeeded despite injected chmod failure")
	}
	if _, err := os.Stat(live); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("partial replacement was left at live path: %v", err)
	}
}

// writeRestoreCandidate builds a minimal SQLite file that passes Verify's shape
// checks — the magic bytes, the four tables and an operator account — and
// records the given schema version. Verify only counts rows and reads table
// names, so placeholder tables are enough.
func writeRestoreCandidate(t *testing.T, dir string, version int) string {
	t.Helper()
	path := filepath.Join(dir, "candidate.db")
	handle, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatalf("opening the candidate database failed: %v", err)
	}
	defer handle.Close() //nolint:errcheck // test fixture

	for _, stmt := range []string{
		`CREATE TABLE AppUser (IsDeleted INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE Tunnel (Placeholder INTEGER)`,
		`CREATE TABLE RouteRule (Placeholder INTEGER)`,
		`CREATE TABLE AppSetting (Placeholder INTEGER)`,
		`INSERT INTO AppUser (IsDeleted) VALUES (0)`,
	} {
		if _, err := handle.Exec(stmt); err != nil {
			t.Fatalf("building the candidate database failed: %v\nstatement: %s", err, stmt)
		}
	}
	if version > 0 {
		if _, err := handle.Exec(
			`CREATE TABLE SchemaVersion (SchemaVersionID INTEGER PRIMARY KEY, Version INTEGER, AppliedDate TEXT)`); err != nil {
			t.Fatalf("creating SchemaVersion failed: %v", err)
		}
		if _, err := handle.Exec(
			`INSERT INTO SchemaVersion (SchemaVersionID, Version) VALUES (1, ?)`, version); err != nil {
			t.Fatalf("recording the candidate schema version failed: %v", err)
		}
	}
	return path
}

// TestVerifyRefusesADatabaseFromANewerPanel covers A3-023: a backup recorded by
// a schema version newer than this build understands must be refused before
// Install, because startup migration only moves the version forward — it cannot
// know the tables of a future release.
func TestVerifyRefusesADatabaseFromANewerPanel(t *testing.T) {
	path := writeRestoreCandidate(t, t.TempDir(), db.SchemaVersion+1)

	err := Verify(context.Background(), path)
	if err == nil {
		t.Fatal("Verify accepted a database from a newer panel version")
	}
	if !strings.Contains(err.Error(), "newer") {
		t.Fatalf("Verify failed for an unexpected reason: %v", err)
	}
}

// TestVerifyAcceptsTheCurrentSchemaVersion is the control for the test above:
// the same file at the build's own schema version is still restorable, so the
// refusal is about the version direction, not the version check itself.
func TestVerifyAcceptsTheCurrentSchemaVersion(t *testing.T) {
	path := writeRestoreCandidate(t, t.TempDir(), db.SchemaVersion)

	if err := Verify(context.Background(), path); err != nil {
		t.Fatalf("Verify refused a current-version database: %v", err)
	}
}
