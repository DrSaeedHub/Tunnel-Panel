package route

import (
	"testing"
	"time"

	"github.com/sageparadax/Tunnel-Panel/internal/rules"
)

func TestConntrackObserveIndexesOverlappingExactAndRangeRules(t *testing.T) {
	specs := []rules.RouteSpec{
		{
			RouteRuleID: 1, Protocol: rules.ProtocolTCP,
			BindAddress: "203.0.113.10", BindPorts: rules.PortRange{Port: 8443},
		},
		{
			RouteRuleID: 2, Protocol: rules.ProtocolBoth,
			BindPorts: rules.PortRange{Port: 8400, End: 8500},
		},
		{
			RouteRuleID: 3, Protocol: rules.ProtocolUDP,
			BindAddress: "203.0.113.20", BindPorts: rules.PortRange{Port: 8443},
		},
	}
	flows := []Flow{
		{Protocol: "TCP", SourceAddress: "192.0.2.1", SourcePort: 1001, BindAddress: "203.0.113.10", BindPort: 8443},
		{Protocol: "udp", SourceAddress: "192.0.2.2", SourcePort: 1002, BindAddress: "203.0.113.20", BindPort: 8443},
		{Protocol: "udp", SourceAddress: "192.0.2.3", SourcePort: 1003, BindAddress: "198.51.100.1", BindPort: 8499},
	}

	got := newConntrackState().observe(specs, flows, time.Now())
	for id, want := range map[int64]int{1: 1, 2: 2, 3: 1} {
		if got[id].Active != want {
			t.Errorf("rule %d active connections = %d, want %d", id, got[id].Active, want)
		}
	}
}

func BenchmarkConntrackObserveManyExactRules(b *testing.B) {
	const ruleCount, flowCount = 100, 10_000
	specs := make([]rules.RouteSpec, ruleCount)
	for i := range specs {
		specs[i] = rules.RouteSpec{
			RouteRuleID: int64(i + 1), Protocol: rules.ProtocolTCP,
			BindPorts: rules.PortRange{Port: 10_000 + i},
		}
	}
	flows := make([]Flow, flowCount)
	for i := range flows {
		flows[i] = Flow{
			Protocol: "tcp", SourceAddress: "192.0.2.1", SourcePort: 1_000 + i,
			BindAddress: "203.0.113.10", BindPort: 10_000 + i%ruleCount,
			DestinationAddress: "198.51.100.10", DestinationPort: 2044,
		}
	}

	state := newConntrackState()
	now := time.Now()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		now = now.Add(time.Second)
		state.observe(specs, flows, now)
	}
}
