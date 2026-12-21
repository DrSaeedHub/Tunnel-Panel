package route

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/sageparadax/Tunnel-Panel/internal/i18n"
	"github.com/sageparadax/Tunnel-Panel/internal/persist"
	"github.com/sageparadax/Tunnel-Panel/internal/safety"
	"github.com/sageparadax/Tunnel-Panel/internal/validate"
)

// The kernel parameters a relay cannot work without, and the two files the
// conntrack figures come from.
const (
	SysctlIPv4Forward = "net.ipv4.ip_forward"
	SysctlIPv6Forward = "net.ipv6.conf.all.forwarding"
	// SysctlConntrackAcct makes the kernel count bytes and packets on every
	// tracked connection. It is off by default, and without it a relay can
	// report thousands of connections and not one byte on any of them.
	SysctlConntrackAcct = "net.netfilter.nf_conntrack_acct"

	procIPv4Forward   = "proc/sys/net/ipv4/ip_forward"
	procIPv6Forward   = "proc/sys/net/ipv6/conf/all/forwarding"
	procConntrackMax  = "proc/sys/net/netfilter/nf_conntrack_max"
	procConntrackAcct = "proc/sys/net/netfilter/nf_conntrack_acct"
	procConntrackUsed = "proc/sys/net/netfilter/nf_conntrack_count"
)

// LowConntrackMax is the table size at or below which a busy relay is at
// risk. The
// kernel sizes the table from the machine's memory, which has nothing to do
// with how many connections a relay carries, so a small VPS routinely ships
// with a limit a single busy service can exhaust — and when it does, new
// connections are dropped with nothing in the logs to explain it.
const LowConntrackMax = 65536

// Forwarding owns the kernel parameters and the panel's own sysctl file
// (§2.3).
//
// The panel turns forwarding on, records what it was before, and never turns it
// off by itself: other software on the host may have come to depend on it, and
// silently taking it away would break that software in a way nobody would think
// to attribute to a tunnel panel.
type Forwarding struct {
	// Root is "/" in production and a fixture directory in tests, which is what
	// makes this testable without root and without touching the machine.
	Root string
	// SysctlPath is the panel's own sysctl file.
	SysctlPath string
	Store      *persist.Store
	Renderer   *persist.Renderer
	Guard      *safety.RouteGuard
	Log        *slog.Logger
	// ConntrackManaged reports whether the panel keeps the connection
	// tracking table sized itself (routes.manage_conntrack). Nil means it does
	// not. It changes what a small table is worth telling the operator: with
	// it on, the panel raises the limit within a minute, and a warning telling
	// them to raise it describes work that is already being done.
	ConntrackManaged func() bool
}

type kernelSettingSnapshot struct {
	path  string
	value []byte
}

// NewForwarding returns a forwarding manager rooted at the real filesystem.
func NewForwarding(store *persist.Store, renderer *persist.Renderer, guard *safety.RouteGuard) *Forwarding {
	return &Forwarding{Root: "/", SysctlPath: persist.SysctlPath, Store: store, Renderer: renderer, Guard: guard, Log: slog.Default()}
}

func (f *Forwarding) path(parts ...string) string {
	root := f.Root
	if root == "" {
		root = "/"
	}
	return filepath.Join(append([]string{root}, parts...)...)
}

func (f *Forwarding) sysctlFile() string {
	if strings.TrimSpace(f.SysctlPath) == "" {
		return persist.SysctlPath
	}
	return f.SysctlPath
}

// Status is the whole forwarding picture, which GET /system/forwarding returns.
type ForwardingStatus struct {
	IPv4Forwarding bool `json:"ipv4_forwarding"`
	IPv6Forwarding bool `json:"ipv6_forwarding"`
	// PanelManaged reports that the panel's own sysctl file is in place, which
	// is how it knows it was the one that turned forwarding on.
	PanelManaged bool `json:"panel_managed"`
	// ByteAccounting reports whether the kernel counts bytes on every tracked
	// connection. Off by default, and the reason a busy relay can report
	// thousands of connections and no traffic on any one of them.
	ByteAccounting bool   `json:"byte_accounting"`
	SysctlPath     string `json:"sysctl_path"`
	// PreviousValues are what the parameters held before the panel changed
	// them, which is what makes the revert offer concrete.
	PreviousValues map[string]string `json:"previous_values,omitempty"`
	CanRevert      bool              `json:"can_revert"`

	ConntrackCount        int     `json:"conntrack_count"`
	ConntrackMax          int     `json:"conntrack_max"`
	ConntrackUsagePercent float64 `json:"conntrack_usage_percent"`

	// Backend and Namespace name what is carrying the rules, so this one
	// endpoint answers "is forwarding working on this host".
	Backend   string `json:"backend,omitempty"`
	Namespace string `json:"namespace,omitempty"`

	Warnings []validate.Warning `json:"warnings,omitempty"`
}

// Warning codes this subsystem adds.
const (
	WarnForwardingDisabled = "IP_FORWARDING_DISABLED"
	WarnConntrackUsage     = "CONNTRACK_TABLE_FILLING"
	WarnConntrackMaxLow    = "CONNTRACK_MAX_LOW"
)

// Status reads the live state. needIPv6 says whether any enabled rule works in
// IPv6, and enabledRules how many rules are enabled at all, because both change
// what is worth warning about.
func (f *Forwarding) Status(ctx context.Context, needIPv6 bool, enabledRules int, warnPercent float64) ForwardingStatus {
	status := ForwardingStatus{
		IPv4Forwarding: f.readFlag(procIPv4Forward),
		IPv6Forwarding: f.readFlag(procIPv6Forward),
		SysctlPath:     f.sysctlFile(),
	}

	if content, err := os.ReadFile(f.sysctlFile()); err == nil {
		owned := strings.Contains(string(content), persist.OwnershipMarker)
		status.PanelManaged = owned
		if owned {
			status.PreviousValues = persist.ParsePreviousValues(string(content))
			status.CanRevert = len(status.PreviousValues) > 0
		}
	}

	status.ByteAccounting = f.ByteAccounting()
	status.ConntrackMax = f.readNumber(procConntrackMax)
	status.ConntrackCount = f.readNumber(procConntrackUsed)
	if status.ConntrackMax > 0 {
		status.ConntrackUsagePercent = float64(status.ConntrackCount) / float64(status.ConntrackMax) * 100
	}

	// The details carry every figure a message is built from, so the interface
	// can say the same thing in the operator's language rather than in this
	// one.
	if enabledRules > 0 && !status.IPv4Forwarding {
		status.Warnings = append(status.Warnings, validate.Warning{
			Code: WarnForwardingDisabled, Field: SysctlIPv4Forward,
			Message: i18n.T(ctx, "%d forwarding rule(s) are enabled but this kernel is not forwarding "+
				"packets, so none of them can carry traffic. The rules are installed and doing nothing.",
				enabledRules),
			Details: map[string]any{"family": "ipv4", "stage": "live", "enabled_rules": enabledRules},
		})
	}
	if needIPv6 && !status.IPv6Forwarding {
		status.Warnings = append(status.Warnings, validate.Warning{
			Code: WarnForwardingDisabled, Field: SysctlIPv6Forward,
			Message: i18n.T(ctx, "An enabled rule forwards IPv6, but this kernel is not forwarding IPv6 packets."),
			Details: map[string]any{"family": "ipv6", "stage": "live", "enabled_rules": enabledRules},
		})
	}
	usage := map[string]any{
		"percent": int(status.ConntrackUsagePercent + 0.5),
		"count":   status.ConntrackCount, "max": status.ConntrackMax,
	}
	if warnPercent > 0 && status.ConntrackMax > 0 && status.ConntrackUsagePercent >= warnPercent {
		status.Warnings = append(status.Warnings, validate.Warning{
			Code: WarnConntrackUsage,
			Message: i18n.T(ctx, "The connection tracking table is %.0f%% full (%d of %d). When it "+
				"fills, new connections are dropped and nothing in the logs explains it.",
				status.ConntrackUsagePercent, status.ConntrackCount, status.ConntrackMax),
			Details: usage,
		})
	}
	// At or below, not below. 65536 is the stock default on the machines this
	// panel runs on, and a strict comparison meant the one value most likely
	// to be too small was the one value that never warned.
	if enabledRules > 0 && status.ConntrackMax > 0 && status.ConntrackMax <= LowConntrackMax {
		managed := f.ConntrackManaged != nil && f.ConntrackManaged()
		message := i18n.T(ctx, "The connection tracking table holds %d connections. A busy relay can "+
			"exhaust it, and when it is full every new connection on this server is refused. Raise "+
			"net.netfilter.nf_conntrack_max if this relay is expected to be busy.", status.ConntrackMax)
		if managed {
			message = i18n.T(ctx, "The connection tracking table holds %d connections, which a busy "+
				"relay can exhaust. The panel keeps it sized for the traffic these rules carry and will "+
				"raise it within a minute.", status.ConntrackMax)
		}
		status.Warnings = append(status.Warnings, validate.Warning{
			Code: WarnConntrackMaxLow, Message: message,
			Details: map[string]any{"max": status.ConntrackMax, "managed": managed},
		})
	}
	return status
}

// RoutesLocalnet reports whether the kernel routes 127.0.0.0/8 off the wire on
// any interface, which a rule relaying to a loopback address cannot work
// without. The per-interface setting and the "all" one combine with OR, so one
// of them being on is enough for the interface it names.
func (f *Forwarding) RoutesLocalnet() bool {
	matches, _ := filepath.Glob(f.path("proc", "sys", "net", "ipv4", "conf", "*", "route_localnet"))
	for _, match := range matches {
		// "default" only seeds interfaces created later; it routes nothing.
		if filepath.Base(filepath.Dir(match)) == "default" {
			continue
		}
		raw, err := os.ReadFile(match)
		if err != nil {
			continue
		}
		if n, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && n > 0 {
			return true
		}
	}
	return false
}

// ByteAccounting reports whether the kernel counts bytes and packets per
// tracked connection.
//
// It is off by default on most kernels, and the symptom is specific: every
// connection is tracked and every one of them reads zero bytes. Attributing
// volume to a destination is impossible without it, so the panel says the
// counting is off rather than reporting that nothing moved.
func (f *Forwarding) ByteAccounting() bool { return f.readFlag(procConntrackAcct) }

// Enable turns forwarding on and persists it to the panel's own file.
//
// It is safe to call when forwarding is already on: the file is rewritten with
// the same content, and nothing else changes. What it records is what the
// parameter held the first time the panel changed it, so the revert offer keeps
// pointing at the operator's original value rather than at the panel's own.
func (f *Forwarding) Enable(ctx context.Context, needIPv6, countBytes bool) error {
	values := []persist.SysctlValue{
		{Key: SysctlIPv4Forward, Value: "1", Previous: f.previousFor(SysctlIPv4Forward, procIPv4Forward)},
	}
	if needIPv6 {
		values = append(values, persist.SysctlValue{
			Key: SysctlIPv6Forward, Value: "1", Previous: f.previousFor(SysctlIPv6Forward, procIPv6Forward),
		})
	}
	if countBytes {
		values = append(values, persist.SysctlValue{
			Key:      SysctlConntrackAcct,
			Value:    "1",
			Previous: f.previousFor(SysctlConntrackAcct, procConntrackAcct),
		})
	}

	var sysctlBefore sysctlSnapshot
	persistSysctl := f.Store != nil && f.Renderer != nil
	if persistSysctl {
		var err error
		sysctlBefore, err = snapshotSysctl(f.sysctlFile())
		if err != nil {
			return i18n.Errorf(ctx, "reading %s: %w", f.sysctlFile(), err)
		}
	}

	for _, v := range values {
		if f.Guard != nil {
			if err := f.Guard.CheckSysctl(v.Key); err != nil {
				return err
			}
		}
	}

	settings := []kernelSettingSnapshot{{path: procIPv4Forward}}
	if needIPv6 {
		settings = append(settings, kernelSettingSnapshot{path: procIPv6Forward})
	}

	path := f.sysctlFile()
	if f.Guard != nil {
		if err := f.Guard.CheckPath(path); err != nil {
			return err
		}
	}
	if f.Store != nil && f.Renderer != nil {
		if _, err := f.Store.Write(ctx, path, f.Renderer.SysctlFile(values), false); err != nil {
			return f.rollbackEnable(ctx, path, sysctlBefore, nil,
				i18n.Errorf(ctx, "writing %s: %w", path, err))
		}
	}

	// The file makes it survive a reboot; this makes it true now. Writing the
	// /proc file is exactly what sysctl -w does, without spawning a process.
	var changed []kernelSettingSnapshot
	for _, setting := range settings {
		full := f.path(setting.path)
		raw, err := os.ReadFile(full)
		if err != nil {
			return f.rollbackEnable(ctx, path, sysctlBefore, changed,
				i18n.Errorf(ctx, "reading %s: %w", full, err))
		}
		setting.value = raw
		changed = append(changed, setting)
		if err := f.writeFlag(ctx, setting.path, "1"); err != nil {
			return f.rollbackEnable(ctx, path, sysctlBefore, changed, err)
		}
	}
	// The counting applies to connections opened after it, so an operator who
	// turns it on watches the figures fill in as the table turns over. A
	// kernel too old to have the parameter is not a failure to apply rules.
	if countBytes {
		if err := f.writeFlag(ctx, procConntrackAcct, "1"); err != nil {
			f.logSkipped(err)
		}
	}
	return nil
}

type sysctlSnapshot struct {
	tracked bool
	existed bool
	content []byte
}

func snapshotSysctl(path string) (sysctlSnapshot, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return sysctlSnapshot{tracked: true}, nil
	}
	if err != nil {
		return sysctlSnapshot{}, err
	}
	return sysctlSnapshot{tracked: true, existed: true, content: raw}, nil
}

func (f *Forwarding) rollbackEnable(ctx context.Context, path string, before sysctlSnapshot,
	changed []kernelSettingSnapshot, cause error) error {
	var rollbackErrors []error
	for i := len(changed) - 1; i >= 0; i-- {
		full := f.path(changed[i].path)
		if err := os.WriteFile(full, changed[i].value, 0o644); err != nil {
			rollbackErrors = append(rollbackErrors,
				i18n.Errorf(ctx, "restoring %s: %w", full, err))
		}
	}

	if f.Store != nil && before.tracked {
		current, err := os.ReadFile(path)
		if before.existed {
			switch {
			case err == nil && bytes.Equal(current, before.content):
			case err != nil:
				rollbackErrors = append(rollbackErrors, i18n.Errorf(ctx, "reading %s: %w", path, err))
			default:
				if _, err := f.Store.Write(ctx, path, string(before.content), false); err != nil {
					rollbackErrors = append(rollbackErrors, i18n.Errorf(ctx, "restoring %s: %w", path, err))
				}
			}
		} else {
			switch {
			case errors.Is(err, os.ErrNotExist):
			case err != nil:
				rollbackErrors = append(rollbackErrors, i18n.Errorf(ctx, "reading %s: %w", path, err))
			default:
				if _, err := f.Store.Remove(ctx, path, false); err != nil {
					rollbackErrors = append(rollbackErrors, i18n.Errorf(ctx, "removing %s: %w", path, err))
				}
			}
		}
	}

	if len(rollbackErrors) == 0 {
		return cause
	}
	return fmt.Errorf("%w; rollback failed: %w", cause, errors.Join(rollbackErrors...))
}

// logSkipped notes a kernel parameter that could not be written but is not
// worth failing an apply over.
func (f *Forwarding) logSkipped(err error) {
	if f.Log != nil {
		f.Log.Warn("a kernel parameter could not be set", "error", err)
	}
}

// Revert puts the parameters back to what they were before the panel changed
// them, and removes the panel's file.
//
// It is only ever called because an operator asked for it. The panel offers
// this when the last rule is deleted and never performs it by itself (§2.3).
func (f *Forwarding) Revert(ctx context.Context) error {
	path := f.sysctlFile()
	if f.Guard != nil {
		if err := f.Guard.CheckPath(path); err != nil {
			return err
		}
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return i18n.Errorf(ctx, "reading %s: %w", path, err)
	}
	if !strings.Contains(string(content), persist.OwnershipMarker) {
		return i18n.Errorf(ctx, "%s was not written by the panel, so the panel will not remove it", path)
	}

	for key, previous := range persist.ParsePreviousValues(string(content)) {
		procPath := procPathFor(key)
		if procPath == "" {
			continue
		}
		if err := f.writeFlag(ctx, procPath, previous); err != nil {
			return err
		}
	}
	if f.Store != nil {
		if _, err := f.Store.Remove(ctx, path, false); err != nil {
			return err
		}
	}
	return nil
}

// previousFor returns the value to record as "what it was before", which is the
// value already recorded if the panel has been here before, and the live value
// otherwise. Recording the live value on every call would eventually record the
// panel's own 1 and make the revert offer meaningless.
func (f *Forwarding) previousFor(key, procPath string) string {
	if content, err := os.ReadFile(f.sysctlFile()); err == nil {
		if recorded, ok := persist.ParsePreviousValues(string(content))[key]; ok {
			return recorded
		}
	}
	if f.readFlag(procPath) {
		return "" // it was already on, so the panel changed nothing to put back
	}
	return "0"
}

func procPathFor(key string) string {
	switch key {
	case SysctlIPv4Forward:
		return procIPv4Forward
	case SysctlIPv6Forward:
		return procIPv6Forward
	case SysctlConntrackAcct:
		return procConntrackAcct
	}
	return ""
}

func (f *Forwarding) readFlag(procPath string) bool {
	return f.readNumber(procPath) > 0
}

func (f *Forwarding) readNumber(procPath string) int {
	raw, err := os.ReadFile(f.path(procPath))
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		return 0
	}
	return n
}

func (f *Forwarding) writeFlag(ctx context.Context, procPath, value string) error {
	full := f.path(procPath)
	if err := os.WriteFile(full, []byte(value+"\n"), 0o644); err != nil {
		return i18n.Errorf(ctx, "setting %s: %w", full, err)
	}
	return nil
}
