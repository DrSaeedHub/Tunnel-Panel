package rules

import (
	"strings"
	"testing"
)

// A rule that also relays traffic the server itself originates has to count
// that traffic. The accounting chain hooks `forward`, and locally-originated
// packets never traverse it: they go output → postrouting on the way out and
// input on the way back. So the counters stayed at zero for traffic the rule
// was demonstrably carrying.
//
// Measured on a live host, with a rule relaying 203.0.113.10:21001 to another
// server's panel and local relaying enabled:
//
//	GET through the forward           -> 200, the far end answered
//	GET /routes/40/connections        -> 7 connections, ESTABLISHED
//	nft list counters                 -> route_40_rx packets 0 bytes 0
//	                                     route_40_tx packets 0 bytes 0
//
// Seven live connections and no bytes is not a plausible pair of readings, and
// the interface shows both, side by side.
func TestLocallyOriginatedTrafficIsCounted(t *testing.T) {
	spec := baseSpec()
	spec.IncludeLocalOriginated = true

	payload, err := nftBackend().Render(Ruleset{Routes: []RouteSpec{spec}})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	text := payload.Parts[0].Text

	// The counters have to be referenced from a chain each direction of that
	// traffic actually passes through. The names are the same objects the
	// forward accounting uses, so a rule's total covers both paths.
	for _, want := range []struct {
		hook, counter, describes string
	}{
		{"hook output", `counter name "route_1_tx"`, "traffic this server sends to the destination"},
		{"hook input", `counter name "route_1_rx"`, "the replies coming back to it"},
	} {
		if !countedUnder(text, want.hook, want.counter) {
			t.Errorf("no %s under a chain hooked on %s, so %s is never counted",
				want.counter, want.hook, want.describes)
		}
	}
}

// A rule that does not relay local traffic must not grow the chains for it —
// an empty chain on every host would be noise, and the renderer omits chains
// with no rules everywhere else.
func TestAnOrdinaryRuleGrowsNoLocalAccountingChains(t *testing.T) {
	payload, err := nftBackend().Render(Ruleset{Routes: []RouteSpec{baseSpec()}})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	text := payload.Parts[0].Text

	for _, hook := range []string{"hook output", "hook input"} {
		if strings.Contains(text, hook) {
			t.Errorf("a rule that does not relay local traffic declared a chain on %s", hook)
		}
	}
}

// countedUnder reports whether the counter appears inside a chain whose
// declaration carries the hook. Searching the whole payload would pass on the
// forward accounting alone, which is the bug this is here to catch.
//
// The hook is on the line after `chain <name> {`, not on it — reading only the
// first line found nothing and reported the fix as absent when it was present.
func countedUnder(text, hook, counter string) bool {
	for _, block := range strings.Split(text, "\tchain ")[1:] {
		lines := strings.SplitN(block, "\n", 3)
		if len(lines) < 2 || !strings.Contains(lines[1], hook) {
			continue
		}
		if strings.Contains(block, counter) {
			return true
		}
	}
	return false
}

// TestIptablesCountsLocallyOriginatedTraffic is CR-014. On iptables the DNS
// rewrite was the only local rule; nothing counted the traffic, while
// verification requires a RoleLocalAccounting rule carrying a counter. The
// result was a fatal failure after every apply and a rollback.
func TestIptablesCountsLocallyOriginatedTraffic(t *testing.T) {
	spec := baseSpec()
	spec.IncludeLocalOriginated = true

	payload, err := iptBackend().Render(Ruleset{Routes: []RouteSpec{spec}})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	text := payload.Parts[0].Text

	if iptChainRoles[ChainLocalOut] != RoleLocalAccounting ||
		iptChainRoles[ChainLocalIn] != RoleLocalAccounting {
		t.Fatalf("the local chains are not attributed to %s: %q, %q",
			RoleLocalAccounting, iptChainRoles[ChainLocalOut], iptChainRoles[ChainLocalIn])
	}

	for _, chain := range []string{ChainLocalOut, ChainLocalIn} {
		found := false
		for _, rule := range iptTableRules(text, "filter") {
			if strings.HasPrefix(rule, "-A "+chain+" ") {
				found = true
				if strings.Contains(rule, " -j ") {
					t.Errorf("a local accounting rule carries a target: %s", rule)
				}
				if _, ok := ParseIdentity(rule); !ok {
					t.Errorf("a local accounting rule carries no identity: %s", rule)
				}
			}
		}
		if !found {
			t.Errorf("the payload has no counting rule in %s", chain)
		}
	}

	// Verification identifies the role by the word "counter" in the live rule
	// text, which is why the chain names carry it.
	live := Live{Backend: BackendIptablesNft}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "-A "+ChainLocalOut+" ") ||
			strings.HasPrefix(line, "-A "+ChainLocalIn+" ") {
			live.Rules = append(live.Rules, ParseIptablesRules(line)...)
		}
	}
	if len(live.Rules) == 0 {
		t.Fatal("no local accounting rule could be read back from the payload")
	}
	for _, rule := range live.Rules {
		if rule.Role != RoleLocalAccounting {
			t.Errorf("a local accounting rule was read back with role %q", rule.Role)
		}
		if !strings.Contains(strings.ToLower(rule.Text), "counter") {
			t.Errorf("the live rule text does not identify the accounting role: %s", rule.Text)
		}
	}
}

// TestAnOrdinaryIptablesRuleGrowsNoLocalAccountingRules is the counterpart:
// declaring the chains is harmless, but a rule that does not relay local
// traffic must not put anything in them.
func TestAnOrdinaryIptablesRuleGrowsNoLocalAccountingRules(t *testing.T) {
	payload, err := iptBackend().Render(Ruleset{Routes: []RouteSpec{baseSpec()}})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	for _, chain := range []string{ChainLocalOut, ChainLocalIn} {
		for _, rule := range iptTableRules(payload.Parts[0].Text, "filter") {
			if strings.HasPrefix(rule, "-A "+chain+" ") {
				t.Errorf("a rule that does not relay local traffic has a counting rule in %s: %s",
					chain, rule)
			}
		}
	}
}
