package config

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
)

var envFileWriteMu sync.Mutex

// EnvFileGetenv returns a getenv that falls back to the environment file when a
// variable is absent from the process environment.
//
// The binary is normally started by systemd, which reads EnvFilePath itself, so
// the process environment already carries these values and the file is never
// consulted. The case this exists for is every other caller: the installer runs
// `gre-panel --print-address` from a plain shell to ask where the panel is
// before health-checking it, and a plain shell has not sourced that file.
//
// Without this, BindPort fell back to DefaultBindPort, and address.Resolve
// compared that default against the seed recorded at the last start, found them
// different, and concluded an operator had edited the file — so the environment
// "won" and the panel reported a port it was not on. Measured on a live host:
//
//	gre-panel --print-address                          -> port 8787, source "environment"
//	( . /etc/gre-panel/gre-panel.env; gre-panel --print-address ) -> port 8443, source "database"
//
// The installer then health-checked 8787, found nothing, and reported a working
// panel as a failed install. The drift check is right about the case it was
// written for; it simply cannot tell an operator's edit from a process that
// never loaded the file at all. Reading the file here removes the ambiguity at
// the source rather than teaching every caller to remember.
//
// The process environment always wins, so systemd's values are never overridden
// and an explicit variable still beats the file.
func EnvFileGetenv(path string, base func(string) string) func(string) string {
	if base == nil {
		base = func(string) string { return "" }
	}
	var (
		loaded bool
		values map[string]string
	)
	return func(key string) string {
		if v := base(key); v != "" {
			return v
		}
		if !loaded {
			loaded = true
			values = readEnvFile(path)
		}
		return values[key]
	}
}

// readEnvFile parses the KEY=VALUE lines systemd's EnvironmentFile= accepts.
// A missing or unreadable file is not an error: it is what a host looks like
// before the first install, and the defaults are the whole truth then.
func readEnvFile(path string) map[string]string {
	out := map[string]string{}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close() //nolint:errcheck // read-only

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		// systemd-compatible quoted values preserve unusual TLS path characters.
		// single-quoted values written by an operator are also accepted.
		if len(value) >= 2 {
			if (value[0] == '"' && value[len(value)-1] == '"') ||
				(value[0] == '\'' && value[len(value)-1] == '\'') {
				if value[0] == '"' {
					if unquoted, err := strconv.Unquote(value); err == nil {
						value = unquoted
					} else {
						value = value[1 : len(value)-1]
					}
				} else {
					value = value[1 : len(value)-1]
				}
			}
		}
		if key != "" {
			out[key] = value
		}
	}
	return out
}

// SetEnvFileValues atomically updates keys in a systemd EnvironmentFile while
// preserving unrelated settings and comments. The file is private because it
// may contain paths to TLS private keys.
func SetEnvFileValues(path string, updates map[string]string) error {
	if len(updates) == 0 {
		return errors.New("no environment values to update")
	}
	envFileWriteMu.Lock()
	defer envFileWriteMu.Unlock()

	for key, value := range updates {
		if key == "" || strings.Trim(key, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") != "" ||
			strings.IndexAny(value, "\x00\r\n") >= 0 {
			return fmt.Errorf("invalid environment value for %q", key)
		}
	}

	body, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("reading environment file: %w", err)
	}
	lines := strings.Split(string(body), "\n")
	remaining := make(map[string]string, len(updates))
	for key, value := range updates {
		remaining[key] = value
	}
	for i, line := range lines {
		key, _, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		value, found := updates[key]
		if !found {
			continue
		}
		lines[i] = key + "=" + strconv.Quote(value)
		delete(remaining, key)
	}
	keys := make([]string, 0, len(remaining))
	for key := range remaining {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		lines = append(lines, key+"="+strconv.Quote(remaining[key]))
	}
	output := strings.TrimRight(strings.Join(lines, "\n"), "\n") + "\n"

	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".gre-panel-env-*")
	if err != nil {
		return fmt.Errorf("creating temporary environment file: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath) //nolint:errcheck // temporary file cleanup
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close() //nolint:errcheck // preserving the original error
		return fmt.Errorf("setting environment file permissions: %w", err)
	}
	if _, err := tmp.WriteString(output); err != nil {
		tmp.Close() //nolint:errcheck // preserving the original error
		return fmt.Errorf("writing temporary environment file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close() //nolint:errcheck // preserving the original error
		return fmt.Errorf("syncing temporary environment file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("closing temporary environment file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("installing environment file: %w", err)
	}
	dirFile, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("opening environment file directory: %w", err)
	}
	defer dirFile.Close() //nolint:errcheck // the directory is already synced
	if err := dirFile.Sync(); err != nil {
		return fmt.Errorf("syncing environment file directory: %w", err)
	}
	return nil
}
