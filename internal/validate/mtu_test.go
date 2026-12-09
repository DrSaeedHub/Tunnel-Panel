package validate

import (
	"testing"

	"github.com/drs/gre-panel/internal/link"
	"github.com/drs/gre-panel/internal/model"
)

func intPtr(v int) *int { return &v }

// TestBareUDPOverheadIsOuterIPv4PlusUDP covers CR-020. BareUDP adds an outer
// IPv4 header and a UDP header, so 20 + 8 = 28 bytes, not 8. The breakdown is
// asserted separately because the old value made the "UDP header" term
// negative in the UI.
func TestBareUDPOverheadIsOuterIPv4PlusUDP(t *testing.T) {
	in := validInput()
	in.TunnelTypeID = model.TunnelTypeBareUDP
	in.InterfaceName = "bareudp-a-1"
	in.BareUDPPort = i64(4556)
	in.BareUDPEtherType = "0x0800"

	advice := AdviseMtu(in, "eth0", 1500)
	if advice.Overhead != 28 {
		t.Fatalf("BareUDP overhead = %d, want 28 (20 outer IPv4 + 8 UDP)", advice.Overhead)
	}
	if advice.Recommended != 1472 {
		t.Fatalf("BareUDP recommended MTU = %d, want 1472", advice.Recommended)
	}
	want := []MtuTerm{
		{Name: "outer IPv4 header", Bytes: 20},
		{Name: "UDP header", Bytes: 8},
	}
	if len(advice.Breakdown) != len(want) {
		t.Fatalf("BareUDP breakdown = %+v, want %+v", advice.Breakdown, want)
	}
	for i := range want {
		if advice.Breakdown[i].Bytes != want[i].Bytes {
			t.Fatalf("BareUDP breakdown = %+v, want %+v", advice.Breakdown, want)
		}
	}
}

// TestERSPANOverheadAccountsForTheGREHeaderAndVersion covers the second half of
// CR-020. ERSPAN is a GRE variant: the outer IPv4 header (20), the 4-byte GRE
// base header, and the ERSPAN header, which is 8 bytes for v1 (type II) and 12
// bytes for v2 (type III). A missing version means v1, the kernel default.
func TestERSPANOverheadAccountsForTheGREHeaderAndVersion(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version *int
		want    int
		header  int
	}{
		{"no version means v1", nil, 32, 8},
		{"v1 type II", intPtr(1), 32, 8},
		{"v2 type III", intPtr(2), 36, 12},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Overhead(OverheadInput{Kind: link.KindERSPAN, ErspanVersion: tc.version})
			if got != tc.want {
				t.Fatalf("ERSPAN overhead = %d, want %d", got, tc.want)
			}

			in := validInput()
			in.TunnelTypeID = model.TunnelTypeERSPAN
			in.InterfaceName = "erspan-a-1"
			in.ErspanVersion = nil
			if tc.version != nil {
				in.ErspanVersion = i64(int64(*tc.version))
			}
			advice := AdviseMtu(in, "eth0", 1600)
			if advice.Overhead != tc.want {
				t.Fatalf("advised ERSPAN overhead = %d, want %d", advice.Overhead, tc.want)
			}
			terms := map[string]int{}
			for _, term := range advice.Breakdown {
				terms[term.Name] = term.Bytes
			}
			if terms["outer IPv4 header"] != 20 || terms["GRE base header"] != 4 ||
				terms["ERSPAN header"] != tc.header {
				t.Fatalf("ERSPAN breakdown = %+v, want 20 + 4 + %d", advice.Breakdown, tc.header)
			}
			sum := 0
			for _, term := range advice.Breakdown {
				sum += term.Bytes
			}
			if sum != advice.Overhead {
				t.Fatalf("breakdown sums to %d but overhead is %d", sum, advice.Overhead)
			}
		})
	}
}
