package route

import (
	"testing"

	"github.com/sageparadax/Tunnel-Panel/internal/rules"
)

// TestSatisfiedMatchesAnAddressTheKernelSpellsDifferently covers A2A-012:
// verification compared addresses as plain substrings, so an IPv6 destination
// stored in one spelling never matched the kernel's rendering of the same
// address in another, and a correctly applied rule was reported missing.
func TestSatisfiedMatchesAnAddressTheKernelSpellsDifferently(t *testing.T) {
	live := rules.Live{Rules: []rules.LiveRule{{
		RouteRuleID: 1,
		Role:        rules.RoleForward,
		// nftables renders the canonical compressed spelling.
		Text: "ip6 daddr 2001:db8::1 tcp dport 443 counter accept",
	}}}

	// The stored spelling is uncompressed; the kernel's is compressed.
	want := expectation{
		routeRuleID: 1,
		role:        rules.RoleForward,
		contains:    []string{"2001:db8:0:0:0:0:0:1", "accept"},
	}
	if !satisfied(live, want) {
		t.Error("a rule whose destination is stored uncompressed did not match " +
			"the kernel's compressed rendering")
	}
}

// TestSatisfiedMatchesAnUncompressedKernelRendering is the other direction:
// ip6tables writes every group out, so a canonical stored address has to find
// its uncompressed spelling in the live text.
func TestSatisfiedMatchesAnUncompressedKernelRendering(t *testing.T) {
	live := rules.Live{Rules: []rules.LiveRule{{
		RouteRuleID: 1,
		Role:        rules.RoleForward,
		// ip6tables renders without :: compression.
		Text: "2001:db8:0:0:0:0:0:2 tcp dport 443 accept",
	}}}

	want := expectation{
		routeRuleID: 1,
		role:        rules.RoleForward,
		contains:    []string{"2001:db8::2", "accept"},
	}
	if !satisfied(live, want) {
		t.Error("a rule whose destination is stored compressed did not match " +
			"the kernel's uncompressed rendering")
	}
}

// TestSatisfiedStillNeedsEveryToken covers the guard around the change: a
// rule that carries the address but not the rest of the expectation still does
// not satisfy it.
func TestSatisfiedStillNeedsEveryToken(t *testing.T) {
	live := rules.Live{Rules: []rules.LiveRule{{
		RouteRuleID: 1,
		Role:        rules.RoleForward,
		Text:        "ip6 daddr 2001:db8::1 tcp dport 443 drop",
	}}}

	want := expectation{
		routeRuleID: 1,
		role:        rules.RoleForward,
		contains:    []string{"2001:db8::1", "accept"},
	}
	if satisfied(live, want) {
		t.Error("an address spelling match made the expectation pass without " +
			"its other tokens")
	}
}
