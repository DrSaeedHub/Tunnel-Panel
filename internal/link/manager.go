package link

import (
	"github.com/drs/gre-panel/internal/exec"
	"github.com/drs/gre-panel/internal/i18n"
)

// Every implementation is checked against the interface at compile time, so a
// method added to LinkManager cannot be forgotten in one of them.
var (
	_ LinkManager = (*Netlink)(nil)
	_ LinkManager = (*IPCommand)(nil)
	_ LinkManager = (*Fake)(nil)
	_ LinkManager = (*Fallback)(nil)
)

// Options selects which implementation the panel uses.
type Options struct {
	// IPBin is the resolved path of the ip binary, or "" when none was found.
	IPBin string
	// Runner executes the fallback path's commands.
	Runner exec.Runner
	// DevMode substitutes the fake manager, so the panel can be developed and
	// demonstrated without root and without touching the host (§5.1).
	DevMode bool
	// ForceIPCommand routes every call through the `ip` fallback. This is the
	// troubleshooting switch of §8.1.
	ForceIPCommand bool
}

// Select builds the link manager for these options.
//
// The normal result is netlink with the `ip` command behind it: netlink serves
// what it can express, and the fallback picks up the IPv6 GRE variants and the
// attributes the library does not carry.
func Select(opts Options) LinkManager {
	if opts.DevMode {
		return NewFakeWithHost()
	}
	primary := NewNetlink()
	if opts.IPBin == "" {
		return primary
	}
	fallback := NewFallback(primary, NewIPCommand(opts.IPBin, opts.Runner))
	fallback.Forced = opts.ForceIPCommand
	return fallback
}

// MergeCapabilities folds several managers' capabilities into the per-type view
// the capabilities endpoint reports, attributing each type to the manager that
// would actually serve it. Its notes are said in the panel's language.
func MergeCapabilities(managers ...LinkManager) map[string]TypeSupport {
	out := map[string]TypeSupport{}
	for _, kind := range TunnelKinds() {
		out[kind] = TypeSupport{
			Manager: "", Note: i18n.P("no link manager can serve this type"),
			Candidates: TunnelManagerCandidates(kind), State: CapabilityUnknown,
		}
	}
	for _, m := range managers {
		if m == nil {
			continue
		}
		caps := m.Capabilities()
		for kind, support := range caps.TunnelTypes {
			existing, ok := out[kind]
			if ok && existing.Supported {
				continue
			}
			if support.Supported {
				if support.State == "" {
					support.State = CapabilitySupported
				}
				out[kind] = support
				continue
			}
			if support.State == "" {
				support.State = CapabilityUnknown
			}
			if !ok || existing.State != CapabilityUnsupported || support.State == CapabilityUnsupported {
				out[kind] = support
			}
		}
	}
	return out
}
