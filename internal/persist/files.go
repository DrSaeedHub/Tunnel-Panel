package persist

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/sageparadax/Tunnel-Panel/internal/audit"
	"github.com/sageparadax/Tunnel-Panel/internal/exec"
	"github.com/sageparadax/Tunnel-Panel/internal/i18n"
)

// renameFile is os.Rename, named so a test can exercise the failure path that
// must clean up the temporary file.
var renameFile = os.Rename

// UnitFileMode is the permission mask for a generated unit file. systemd units
// are ordinarily world-readable and carry no secrets.
const UnitFileMode os.FileMode = 0o644

// BackupSuffix marks a copy of a file the panel took over from something else
// (§17.3). The timestamp keeps repeated takeovers from overwriting each other.
const BackupSuffix = ".gre-panel-backup"

// ErrNotPanelOwned is returned when an operation would delete or overwrite a
// file the panel did not write. It is a hard invariant, not a warning: the file
// belongs to whatever created it (§17.3).
var ErrNotPanelOwned = errors.New("persist: this file was not written by the panel")

// notOwnedError is ErrNotPanelOwned said as a whole sentence that names the
// file, in the language of the request. errors.Is still recognises it.
type notOwnedError struct{ sentence string }

func (e *notOwnedError) Error() string { return e.sentence }
func (e *notOwnedError) Unwrap() error { return ErrNotPanelOwned }

// Store reads and writes the generated files and drives systemctl.
type Store struct {
	SystemdDir   string
	NetworkdDir  string
	SystemctlBin string
	Runner       exec.Runner
	// Now supplies the timestamp used in backup file names, injected so a test
	// gets a predictable path.
	Now func() time.Time
}

// NewStore returns a store writing into the given directories.
func NewStore(systemdDir, networkdDir, systemctlBin string, runner exec.Runner) *Store {
	if runner == nil {
		runner = exec.NewRunner()
	}
	return &Store{
		SystemdDir:   systemdDir,
		NetworkdDir:  networkdDir,
		SystemctlBin: systemctlBin,
		Runner:       runner,
		Now:          time.Now,
	}
}

// UnitPath is the absolute path of a tunnel's unit file.
func (s *Store) UnitPath(interfaceName string) string {
	return filepath.Join(s.SystemdDir, UnitName(interfaceName))
}

// KeepaliveUnitPath is the absolute path of a tunnel's keepalive unit file.
func (s *Store) KeepaliveUnitPath(interfaceName string) string {
	return filepath.Join(s.SystemdDir, KeepaliveUnitName(interfaceName))
}

// NetdevPath and NetworkPath are the absolute paths of the networkd files.
func (s *Store) NetdevPath(interfaceName string) string {
	return filepath.Join(s.NetworkdDir, NetdevName(interfaceName))
}

func (s *Store) NetworkPath(interfaceName string) string {
	return filepath.Join(s.NetworkdDir, NetworkName(interfaceName))
}

// Exists reports whether a file is present.
func Exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// IsPanelOwned reports whether the file's first line is the ownership marker,
// the one place the panel writes it. A file that merely quotes the marker
// somewhere in its body — a comment, an example, a manual page — is not the
// panel's, and must not be overwritten or deleted without a takeover (§17.3).
// A file that does not exist counts as owned, because writing it creates it
// fresh.
//
// It is handed no request, so a file it cannot read is reported in the
// panel's language.
func IsPanelOwned(path string) (bool, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, i18n.Errorf(context.Background(), "reading %s: %w", path, err)
	}
	head := raw
	if i := bytes.IndexByte(head, '\n'); i >= 0 {
		head = head[:i]
	}
	head = bytes.TrimSuffix(head, []byte("\r"))
	// The marker may stand alone or carry the key=value attributes the
	// renderer appends to it; anything else, including a longer value whose
	// text merely begins with the marker, is not the panel's.
	return bytes.Equal(head, []byte(OwnershipMarker)) ||
		bytes.HasPrefix(head, []byte(OwnershipMarker+" ")), nil
}

// Write writes a generated file atomically, refusing to overwrite one the panel
// does not own unless takeover is set, and backing the original up first when
// it is (§17.3).
func (s *Store) Write(ctx context.Context, path, content string, takeover bool) (backupPath string, err error) {
	owned, err := IsPanelOwned(path)
	if err != nil {
		return "", err
	}
	if !owned {
		if !takeover {
			return "", &notOwnedError{i18n.T(ctx, "%s was not written by the panel. Adopt the tunnel "+
				"with takeover to let the panel manage it", path)}
		}
		backupPath, err = s.Backup(ctx, path)
		if err != nil {
			return "", err
		}
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return backupPath, i18n.Errorf(ctx, "creating %s: %w", filepath.Dir(path), err)
	}
	// Write to a sibling and rename, so a crash mid-write cannot leave systemd
	// reading half a unit file. The temporary name is unique, so two writers
	// cannot overwrite each other's partial file, and the file is synced before
	// the rename so the installed unit is whole after a power loss.
	dir := filepath.Dir(path)
	temp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return backupPath, i18n.Errorf(ctx, "creating a temporary file beside %s: %w", path, err)
	}
	tempPath := temp.Name()
	installed := false
	defer func() {
		if installed {
			return
		}
		_ = temp.Close()
		_ = os.Remove(tempPath)
	}()

	if _, err := temp.WriteString(content); err != nil {
		return backupPath, i18n.Errorf(ctx, "writing %s: %w", tempPath, err)
	}
	if err := temp.Chmod(UnitFileMode); err != nil {
		return backupPath, i18n.Errorf(ctx, "setting permissions on %s: %w", tempPath, err)
	}
	if err := temp.Sync(); err != nil {
		return backupPath, i18n.Errorf(ctx, "syncing %s: %w", tempPath, err)
	}
	if err := temp.Close(); err != nil {
		return backupPath, i18n.Errorf(ctx, "closing %s: %w", tempPath, err)
	}
	if err := renameFile(tempPath, path); err != nil {
		return backupPath, i18n.Errorf(ctx, "installing %s: %w", path, err)
	}
	installed = true
	if err := syncDir(dir); err != nil {
		return backupPath, i18n.Errorf(ctx, "syncing %s: %w", dir, err)
	}
	s.trace(ctx, "write "+path, nil)
	return backupPath, nil
}

// syncDir flushes the directory entry that names the renamed file, so the
// rename itself survives a crash. Windows has no equivalent operation; the
// rename is atomic there without it.
func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close() //nolint:errcheck // read-only directory handle
	return d.Sync()
}

// Backup copies a file aside before the panel takes it over (§17.3).
//
// The name carries the timestamp to the nanosecond and is created with O_EXCL,
// so two takeovers in the same second cannot overwrite each other's copy. The
// copy keeps the original's permission bits, so a private file stays private.
func (s *Store) Backup(ctx context.Context, path string) (string, error) {
	info, statErr := os.Stat(path)
	if errors.Is(statErr, os.ErrNotExist) {
		return "", nil
	}
	if statErr != nil {
		return "", i18n.Errorf(ctx, "checking %s to back it up: %w", path, statErr)
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", i18n.Errorf(ctx, "reading %s to back it up: %w", path, err)
	}
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	stamp := now().UTC().Format("20060102T150405.000000000Z")
	mode := info.Mode().Perm()

	var backup string
	var file *os.File
	for attempt := 0; ; attempt++ {
		name := stamp
		if attempt > 0 {
			name = fmt.Sprintf("%s-%d", stamp, attempt)
		}
		backup = fmt.Sprintf("%s%s.%s", path, BackupSuffix, name)
		file, err = os.OpenFile(backup, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrExist) {
			return "", i18n.Errorf(ctx, "writing the backup %s: %w", backup, err)
		}
		if attempt >= 1000 {
			return "", i18n.Errorf(ctx, "writing the backup %s: %w", backup, err)
		}
	}

	installed := false
	defer func() {
		if installed {
			return
		}
		_ = file.Close()
		_ = os.Remove(backup)
	}()
	if err := file.Chmod(mode); err != nil {
		return "", i18n.Errorf(ctx, "setting permissions on the backup %s: %w", backup, err)
	}
	if _, err := file.Write(raw); err != nil {
		return "", i18n.Errorf(ctx, "writing the backup %s: %w", backup, err)
	}
	if err := file.Sync(); err != nil {
		return "", i18n.Errorf(ctx, "syncing the backup %s: %w", backup, err)
	}
	if err := file.Close(); err != nil {
		return "", i18n.Errorf(ctx, "closing the backup %s: %w", backup, err)
	}
	installed = true
	s.trace(ctx, "backup "+path+" to "+backup, nil)
	return backup, nil
}

// Remove deletes a generated file, refusing to delete one the panel did not
// write unless takeover is set, in which case it is backed up first (§17.3).
// Removing a file that is not there is a success.
func (s *Store) Remove(ctx context.Context, path string, takeover bool) (backupPath string, err error) {
	if !Exists(path) {
		return "", nil
	}
	owned, err := IsPanelOwned(path)
	if err != nil {
		return "", err
	}
	if !owned {
		if !takeover {
			return "", &notOwnedError{i18n.T(ctx, "%s was not written by the panel, so the panel will "+
				"not delete it", path)}
		}
		backupPath, err = s.Backup(ctx, path)
		if err != nil {
			return "", err
		}
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return backupPath, i18n.Errorf(ctx, "removing %s: %w", path, err)
	}
	s.trace(ctx, "remove "+path, nil)
	return backupPath, nil
}

// Read returns the contents of a generated file.
func Read(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func (s *Store) trace(ctx context.Context, detail string, err error) {
	op := audit.Operation{Kind: audit.KindFile, Detail: detail}
	if err != nil {
		op.Error = err.Error()
	}
	audit.TraceFrom(ctx).Add(op)
}
