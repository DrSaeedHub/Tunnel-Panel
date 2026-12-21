package route

import (
	"testing"

	"github.com/sageparadax/Tunnel-Panel/internal/model"
)

// TestDesiredOmitsARuleWhoseSourceSetWouldBeUndeclared covers CR-006: an IPv4
// rule that allows a list holding only IPv6 ranges names a source set, but
// filtering the ranges to the rule's family leaves the set empty, so no set is
// declared. Emitting the rule anyway would point it at a set that does not
// exist; it must be dropped instead.
func TestDesiredOmitsARuleWhoseSourceSetWouldBeUndeclared(t *testing.T) {
	rec := Record{
		RouteRule: model.RouteRule{
			RouteRuleID:     7,
			RouteRuleTitle:  "IPv4 rule allowing an IPv6 list",
			RouteProtocolID: model.RouteProtocolTCP,
			AddressFamilyID: model.AddressFamilyIPv4,
			BindAddress:     "192.0.2.10", BindPort: 8080,
			DestinationAddress: "198.51.100.20", DestinationPort: 8080,
			NatModeID: model.NatModeMasquerade,
			IsEnabled: true,
			SortOrder: 1,
		},
		SourceLists:  []model.SourceList{{SourceListID: 3, Name: "IPv6 only"}},
		SourceRanges: []string{"2001:db8::/32"},
	}

	rs := DesiredOf([]Record{rec})

	declared := map[string]bool{}
	for _, set := range rs.SourceSets {
		declared[set.Name] = true
	}
	for _, spec := range rs.Routes {
		if spec.SourceSet != "" && !declared[spec.SourceSet] {
			t.Fatalf("the rule references the undeclared source set %q", spec.SourceSet)
		}
	}
	if len(rs.Routes) != 0 {
		t.Fatalf("a rule whose source set has no IPv4 range was emitted: %+v", rs.Routes)
	}
}
