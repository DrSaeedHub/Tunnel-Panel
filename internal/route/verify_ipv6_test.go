package route

import (
	"context"
	"testing"

	"github.com/sageparadax/Tunnel-Panel/internal/model"
	"github.com/sageparadax/Tunnel-Panel/internal/rules"
	"github.com/sageparadax/Tunnel-Panel/internal/validate"
)

// noIPv6Backend reports what the wrapped fake can do, except that it cannot
// carry IPv6 — the situation of an iptables host with no ip6tables binaries.
type noIPv6Backend struct{ *rules.Fake }

func (b noIPv6Backend) Capabilities() rules.Capabilities {
	caps := b.Fake.Capabilities()
	if caps.Features == nil {
		caps.Features = map[string]bool{}
	}
	caps.Features[rules.FeatureIPv6] = false
	return caps
}

// TestVerifyDoesNotAwaitIPv6RulesOnABackendWithoutIPv6 covers CR-007: the
// rendered payload carries no IPv6 part on a backend without ip6tables, so
// verification must not expect IPv6 lines and report a correct apply as
// incomplete.
func TestVerifyDoesNotAwaitIPv6RulesOnABackendWithoutIPv6(t *testing.T) {
	fake := rules.NewFake()
	fake.SetLive(rules.Live{Backend: rules.BackendFake})
	service := &Service{backend: noIPv6Backend{Fake: fake}}

	rec := RecordFrom(validate.RouteInput{
		RouteRuleID:     1,
		RouteRuleTitle:  "IPv6 relay",
		RouteProtocolID: model.RouteProtocolTCP,
		AddressFamilyID: model.AddressFamilyIPv6,
		BindAddress:     "2001:db8::1", BindPort: 443,
		DestinationAddress: "2001:db8::2", DestinationPort: 443,
		NatModeID: model.NatModeMasquerade,
		IsEnabled: true,
	})

	report := service.Verify(context.Background(), []Record{rec}, Plan{})
	if !report.Ok {
		t.Fatalf("verification failed on a backend that cannot carry IPv6: %v", report.Failures)
	}
}
