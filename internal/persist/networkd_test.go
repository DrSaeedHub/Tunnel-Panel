package persist

import (
	"strings"
	"testing"

	"github.com/drs/gre-panel/internal/link"
)

func intPtr(v int) *int { return &v }

// TestBareUDPNetdevUsesTheBareUDPSection covers CR-011: systemd.netdev(5)
// describes Kind=bareudp in a [BareUDP] section with DestinationPort=,
// EtherType= (a protocol name, not a hexadecimal number) and MinSourcePort=.
// BareUDP has no local/remote endpoints, TTL or TOS, and the [Tunnel] section
// does not apply to it at all.
func TestBareUDPNetdevUsesTheBareUDPSection(t *testing.T) {
	spec := link.TunnelSpec{
		Name: "bareudp-a-1", Kind: link.KindBareUDP,
		Local: "203.0.113.10", Remote: "198.51.100.20",
		Ttl: 255, Tos: "inherit", Mtu: 1472,
		BareUDPPort:      intPtr(4556),
		BareUDPSrcPort:   intPtr(4557),
		BareUDPEtherType: "0x0800",
	}

	got := renderer().Netdev(spec)

	for _, want := range []string{
		"\n[BareUDP]\n",
		"DestinationPort=4556\n",
		"EtherType=ipv4\n",
		"MinSourcePort=4557\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the BareUDP netdev does not contain %q:\n%s", want, got)
		}
	}
	for _, unwanted := range []string{
		"[Tunnel]", "Local=", "Remote=", "TTL=", "TOS=",
		"\nPort=4556\n", "\nSrcPort=", "EtherType=0x0800",
	} {
		if strings.Contains(got, unwanted) {
			t.Errorf("the BareUDP netdev must not contain %q:\n%s", unwanted, got)
		}
	}
}

// TestErspanNetdevCarriesOnlyTheFieldsRuntimeCarries covers CR-012. The
// runtime path builds ERSPAN with appendErspanArgs + appendCommonTunnelArgs:
// it sends the endpoints, TTL, TOS and PMTUD, but neither GRE keys nor the
// checksum, sequence or ignore-DF flags. ERSPAN is therefore created keyless,
// and persistence must describe the same tunnel or a restart would produce a
// different unit from the one runtime verified.
func TestErspanNetdevCarriesOnlyTheFieldsRuntimeCarries(t *testing.T) {
	spec := link.TunnelSpec{
		Name: "erspan-a-1", Kind: link.KindERSPAN,
		Local: "203.0.113.10", Remote: "198.51.100.20",
		Ttl: 255, Tos: "inherit", Mtu: 1472,
		IKey: u32(11), OKey: u32(22),
		HasInputChecksum: true, HasOutputSequence: true,
		IsIgnoreDf:       true,
		ErspanVersion:    intPtr(1),
		ErspanIndex:      intPtr(42),
		ErspanDirection:  "egress",
		ErspanHardwareID: intPtr(3),
	}

	got := renderer().Netdev(spec)
	if !strings.Contains(got, "ERSPANVersion=1\n") || !strings.Contains(got, "ERSPANIndex=42\n") {
		t.Errorf("the v1 ERSPAN netdev is missing its version or index:\n%s", got)
	}
	for _, unwanted := range []string{
		"ERSPANDirection=", "ERSPANHardwareId=",
		"Key=", "InputKey=", "OutputKey=",
		"SerializeTunneledPackets=", "IgnoreDontFragment=",
	} {
		if strings.Contains(got, unwanted) {
			t.Errorf("the keyless ERSPAN netdev must not contain %q:\n%s", unwanted, got)
		}
	}

	// The unit and the fallback manager run the same argv, so this is the
	// runtime path as well: no GRE key, checksum, sequence or ignore-DF word.
	argv := strings.Join(link.CreateArgs("/sbin/ip", spec), " ")
	for _, unwanted := range []string{" ikey ", " okey ", " icsum", " ocsum", " iseq", " oseq", "ignore-df"} {
		if strings.Contains(" "+argv+" ", unwanted) {
			t.Errorf("the ERSPAN runtime argv must stay keyless, contains %q: %s", unwanted, argv)
		}
	}
}

// TestErspanNetdevWritesTheFieldsOfTheSelectedVersion locks the coupling
// systemd.netdev(5) documents: the index belongs to v1, the direction and
// hardware identifier to v2. Fields of the other version are not written,
// matching the runtime argv that only sends them for their own version.
func TestErspanNetdevWritesTheFieldsOfTheSelectedVersion(t *testing.T) {
	v2 := link.TunnelSpec{
		Name: "erspan-a-2", Kind: link.KindERSPAN,
		Ttl: 255, Tos: "inherit",
		ErspanVersion:    intPtr(2),
		ErspanIndex:      intPtr(42),
		ErspanDirection:  "egress",
		ErspanHardwareID: intPtr(3),
	}
	got := renderer().Netdev(v2)
	for _, want := range []string{"ERSPANVersion=2\n", "ERSPANDirection=egress\n", "ERSPANHardwareId=3\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("the v2 ERSPAN netdev does not contain %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "ERSPANIndex=") {
		t.Errorf("the v2 ERSPAN netdev must not carry a v1 index:\n%s", got)
	}

	v1 := v2
	v1.ErspanVersion = intPtr(1)
	got = renderer().Netdev(v1)
	if !strings.Contains(got, "ERSPANIndex=42\n") {
		t.Errorf("the v1 ERSPAN netdev is missing its index:\n%s", got)
	}
	for _, unwanted := range []string{"ERSPANDirection=", "ERSPANHardwareId="} {
		if strings.Contains(got, unwanted) {
			t.Errorf("the v1 ERSPAN netdev must not contain %q:\n%s", unwanted, got)
		}
	}
}

// TestBareUDPEtherTypeIsSpelledAsANetdevName locks the four protocol names
// systemd.netdev(5) accepts onto the hexadecimal ethertypes the model stores.
func TestBareUDPEtherTypeIsSpelledAsANetdevName(t *testing.T) {
	for _, tc := range []struct {
		hex  string
		want string
	}{
		{"0x0800", "ipv4"},
		{"0x86dd", "ipv6"},
		{"0x8847", "mpls-uc"},
		{"0x8848", "mpls-mc"},
		{"0x86DD", "ipv6"},
	} {
		spec := link.TunnelSpec{
			Name: "bareudp-a-1", Kind: link.KindBareUDP,
			BareUDPPort:      intPtr(4556),
			BareUDPEtherType: tc.hex,
		}
		got := renderer().Netdev(spec)
		if !strings.Contains(got, "EtherType="+tc.want+"\n") {
			t.Errorf("ethertype %s rendered without %q:\n%s", tc.hex, "EtherType="+tc.want, got)
		}
	}
}
