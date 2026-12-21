package monitor

import (
	"github.com/sageparadax/Tunnel-Panel/internal/i18n"
	"github.com/sageparadax/Tunnel-Panel/internal/model"
)

// StateName renders a MonitorState identifier for display and for the API.
func StateName(id int64) string {
	switch id {
	case model.MonitorStateUp:
		return "Up"
	case model.MonitorStateDegraded:
		return "Degraded"
	case model.MonitorStateDown:
		return "Down"
	case model.MonitorStateDisabled:
		return "Disabled"
	}
	return "Unknown"
}

// Classify decides which state a set of figures describes, before hysteresis.
//
// Not enough decided probes yet is Unknown rather than Up: a monitor that has
// just started knows nothing, and saying so is more useful than a confident
// answer drawn from one packet (§10.2).
//
// The reason is said in the panel's language: it is decided in the background,
// with no request behind it, and it is what the state-change event records.
func Classify(stats Stats, cfg Config) (int64, string) {
	if stats.Sent < cfg.StateChangeSamples {
		return model.MonitorStateUnknown, i18n.P(
			"only %d of the %d probes needed for a verdict have finished", stats.Sent, cfg.StateChangeSamples)
	}
	if stats.LossPercent >= cfg.DownLossPercent {
		// Unanswered probes on a path that filters ICMP are not a dead tunnel,
		// so the far end is asked over TCP before the verdict is Down. Its
		// stack answering -- by accepting or by refusing -- is proof that the
		// tunnel carried a packet there and carried the answer back, which is
		// the whole question.
		//
		// Nothing weaker counts. The interface's own byte counters were once
		// read as evidence here, and they cannot be: a GRE interface with no
		// far end at all still counts every probe this monitor sends out of
		// it, so the counters called a tunnel that was never built at the
		// other end up and carrying traffic.
		if stats.PeerAnswered {
			return model.MonitorStateUp, i18n.P(
				"%.1f%% of probes are unanswered, but the far end answered a TCP connection "+
					"across the tunnel: the path is up and ICMP is being filtered",
				stats.LossPercent)
		}
		return model.MonitorStateDown, i18n.P(
			"%.1f%% of probes over the last %d are unanswered, at or above the down threshold of %.1f%%",
			stats.LossPercent, stats.Sent, cfg.DownLossPercent)
	}
	if stats.LossPercent >= cfg.DegradedLossPercent {
		// Partial loss is real loss: some probes did come back, so the far end
		// is answering ICMP and the ones that did not were dropped.
		return model.MonitorStateDegraded, i18n.P(
			"%.1f%% of probes over the last %d are unanswered, at or above the degraded threshold of %.1f%%",
			stats.LossPercent, stats.Sent, cfg.DegradedLossPercent)
	}
	if cfg.DegradedRttMs != nil && stats.RttAvgMs != nil && *stats.RttAvgMs >= *cfg.DegradedRttMs {
		return model.MonitorStateDegraded, i18n.P(
			"the average round-trip time of %.1f ms is at or above the degraded threshold of %.1f ms",
			*stats.RttAvgMs, *cfg.DegradedRttMs)
	}
	return model.MonitorStateUp, i18n.P("%d of %d probes answered", stats.Received, stats.Sent)
}

// Machine applies hysteresis to the classified state.
//
// A state changes only after enough consecutive samples agree on the new one.
// Without it a single lost packet flips the display to Down and the next one
// flips it back, which is the flapping the legacy one-shot check could not
// avoid (§10.2).
type Machine struct {
	current   int64
	candidate int64
	agreed    int
	required  int
	reason    string
	// forced records that the current reason is a fact rather than an
	// inference, so that the evaluator's next sample does not talk over it.
	forced bool
}

// NewMachine returns a machine starting in Unknown.
func NewMachine(required int) *Machine {
	if required < 1 {
		required = 1
	}
	return &Machine{current: model.MonitorStateUnknown, candidate: model.MonitorStateUnknown, required: required}
}

// SetRequired changes the hysteresis depth, which a settings change can do at
// runtime.
func (m *Machine) SetRequired(required int) {
	if required < 1 {
		required = 1
	}
	m.required = required
	if m.agreed > required {
		m.agreed = required
	}
}

// Current returns the state in force, and why.
func (m *Machine) Current() (int64, string) { return m.current, m.reason }

// Release lets measurements explain the state again.
//
// It is called when whatever fact was forced has stopped being true — a prober
// that failed to start and is now running — so that a stale explanation cannot
// outlive its cause while the state itself has not changed.
func (m *Machine) Release() { m.forced = false }

// Transition is one state change, which becomes a MonitorEvent row.
type Transition struct {
	From   int64
	To     int64
	Reason string
}

// Observe feeds one classified sample in and reports a transition when the
// hysteresis threshold is met.
func (m *Machine) Observe(state int64, reason string) (Transition, bool) {
	if state == m.candidate {
		m.agreed++
	} else {
		m.candidate = state
		m.agreed = 1
	}

	if state == m.current {
		// Already there; keep the freshest explanation for the status endpoint
		// — unless the one in force is a fact. An interface that has vanished
		// is Down for a reason a probe timeout cannot discover, and replacing
		// ReasonInterfaceMissing with "100% of probes are unanswered" would
		// tell an operator only the symptom of what the panel already knows
		// (§10.3).
		if !m.forced {
			m.reason = reason
		}
		return Transition{}, false
	}
	if m.agreed < m.required {
		return Transition{}, false
	}

	from := m.current
	m.current = state
	m.reason = reason
	m.forced = false
	return Transition{From: from, To: state, Reason: reason}, true
}

// Force sets the state immediately, skipping hysteresis.
//
// It is used for the two facts that are not measurements and need no
// corroboration: monitoring being switched off, and the interface having
// vanished, which the netlink subscription reports directly (§10.3).
// A forced reason outranks the evaluator's until the state actually changes.
func (m *Machine) Force(state int64, reason string) (Transition, bool) {
	m.candidate = state
	m.agreed = m.required
	m.forced = true
	if m.current == state {
		m.reason = reason
		return Transition{}, false
	}
	from := m.current
	m.current = state
	m.reason = reason
	return Transition{From: from, To: state, Reason: reason}, true
}
