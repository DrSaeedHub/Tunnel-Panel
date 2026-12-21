package persist

import (
	"strings"
	"testing"

	"github.com/sageparadax/Tunnel-Panel/internal/link"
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

// TestErspanNetdevCarriesItsGreKeys covers A1B-004. ERSPAN is a GRE variant:
// the kernel's erspan_validate requires GRE_SEQ|GRE_KEY for v1 and v2, and
// systemd raises GRE_KEY only when a key is configured and GRE_SEQ only when
// SerializeTunneledPackets is on. The .netdev must therefore carry the GRE keys
// just as the GRE netdev does, plus SerializeTunneledPackets, and the runtime
// argv must agree.
func TestErspanNetdevCarriesItsGreKeys(t *testing.T) {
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
	for _, want := range []string{
		"InputKey=11\n", "OutputKey=22\n",
		"SerializeTunneledPackets=yes\n", "IgnoreDontFragment=yes\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the ERSPAN netdev is missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "ERSPANDirection=") || strings.Contains(got, "ERSPANHardwareId=") {
		t.Errorf("a v1 ERSPAN netdev must not carry v2 attributes:\n%s", got)
	}

	// The unit and the fallback manager run the same argv, so the runtime path
	// must raise the GRE key and sequence flags too.
	argv := strings.Join(link.CreateArgs("/sbin/ip", spec), " ")
	for _, want := range []string{" seq ", " ikey 11 ", " okey 22 "} {
		if !strings.Contains(" "+argv+" ", want) {
			t.Errorf("the ERSPAN runtime argv must raise GRE_SEQ|GRE_KEY, missing %q: %s", want, argv)
		}
	}
}

// TestErspanNetdevSymmetricKey covers the one-key form shared with GRE.
func TestErspanNetdevSymmetricKey(t *testing.T) {
	key := 100
	spec := link.TunnelSpec{
		Name: "erspan-a-5", Kind: link.KindERSPAN,
		Ttl: 255, Tos: "inherit",
		ErspanVersion: intPtr(2),
		IKey:          u32(uint32(key)), OKey: u32(uint32(key)),
	}
	got := renderer().Netdev(spec)
	if !strings.Contains(got, "Key=100\n") {
		t.Errorf("a symmetric ERSPAN key must be one Key= line:\n%s", got)
	}
	if strings.Contains(got, "InputKey=") || strings.Contains(got, "OutputKey=") {
		t.Errorf("a symmetric ERSPAN key must not be split:\n%s", got)
	}
	if !strings.Contains(got, "SerializeTunneledPackets=yes\n") {
		t.Errorf("the kernel requires GRE_SEQ for ERSPAN:\n%s", got)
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

// TestBareUDPNetdevDoesNotWriteAnUnsupportedEtherType covers A1B-003: the
// runtime validation accepts any hexadecimal ethertype iproute2 takes, but
// systemd.netdev(5) spells EtherType= only as ipv4, ipv6, mpls-uc or mpls-mc.
// A value outside that vocabulary would make systemd ignore the whole netdev,
// so it must not be written as-is; the file has to say why instead.
func TestBareUDPNetdevDoesNotWriteAnUnsupportedEtherType(t *testing.T) {
	spec := link.TunnelSpec{
		Name: "bareudp-a-1", Kind: link.KindBareUDP,
		BareUDPPort:      intPtr(4556),
		BareUDPEtherType: "0x1234",
	}

	got := renderer().Netdev(spec)

	if strings.Contains(got, "EtherType=0x1234") {
		t.Errorf("the netdev must not carry an EtherType= value systemd ignores:\n%s", got)
	}
	if strings.Contains(got, "\nEtherType=") {
		t.Errorf("no EtherType= may be written while the ethertype is unsupported:\n%s", got)
	}
	if !strings.Contains(got, "0x1234") {
		t.Errorf("the unsupported ethertype must be documented in the file itself:\n%s", got)
	}
	for _, name := range []string{"ipv4", "ipv6", "mpls-uc", "mpls-mc"} {
		if !strings.Contains(got, name) {
			t.Errorf("the comment must name the supported vocabulary, missing %q:\n%s", name, got)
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
