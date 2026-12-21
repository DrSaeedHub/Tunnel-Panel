package tunnel

import (
	"context"
	"strings"
	"testing"

	"github.com/sageparadax/Tunnel-Panel/internal/link"
)

// An IPv6 tunnel has no TTL field: the outer header carries a hop limit, and it
// is the same octet. The writer knows this — link.TunnelArgs uses the hop limit
// when one is set and falls back to the TTL — and the reader knows it too,
// mapping the kernel's hoplimit back onto Ttl. Verification did not: it compared
// the kernel's hop limit against the *desired TTL*, which is a different number
// whenever an operator sets a hop limit without also setting the TTL to match.
//
// Seen on a live host, creating an IP6GRE tunnel with hop_limit 64 and no TTL:
//
//	409 APPLY_FAILED  gre6-c: verification failed: the interface exists but
//	                  TTL is 64, not 255
//
// The apply rolled back correctly, so nothing was left behind — but the tunnel
// could not be created at all. Setting both fields to the same number worked,
// which is what pins the cause: the two write one octet and only one of them
// was being checked. The hop-limit control is new, so this became reachable the
// moment an operator could set it.
func TestAnIPv6TunnelIsVerifiedAgainstItsHopLimit(t *testing.T) {
	hop := 64
	desired := link.TunnelSpec{
		Name: "gre6-1", Kind: link.KindIP6GRE,
		Local: "2001:db8::1", Remote: "2001:db8::2",
		// The TTL the panel defaults to, which is not what was asked for.
		Ttl: 255, Mtu: 1400,
		HopLimit: &hop,
	}
	// What the kernel reports: the hop limit, mapped onto Ttl by the reader.
	observed := link.Link{
		Name: "gre6-1", MTU: 1400,
		Tunnel: &link.TunnelAttrs{Local: "2001:db8::1", Remote: "2001:db8::2", Ttl: 64},
	}

	// The parameter comparisons are reported as one aggregated check, so the
	// assertion is on its detail rather than on a per-field name. Asserting on
	// a check called "TTL" passed vacuously, because no such check exists — the
	// IPv4 case below is what caught that.
	for _, check := range parameterChecks(context.Background(), desired, observed) {
		if !check.Ok && (strings.Contains(check.Detail, "TTL") || strings.Contains(check.Detail, "hop limit")) {
			t.Errorf("verification failed for an IPv6 tunnel whose hop limit was honoured: %s\n"+
				"The hop limit is what was written, so it is what has to be checked.", check.Detail)
		}
	}
}

// The ordinary case has to keep working: an IPv4 tunnel has a TTL and no hop
// limit, and a genuine mismatch must still be reported.
func TestAnIPv4TunnelIsStillVerifiedAgainstItsTtl(t *testing.T) {
	desired := link.TunnelSpec{
		Name: "gre-1", Kind: link.KindGRE,
		Local: "203.0.113.1", Remote: "198.51.100.1", Ttl: 255, Mtu: 1472,
	}
	observed := link.Link{
		Name: "gre-1", MTU: 1472,
		Tunnel: &link.TunnelAttrs{Local: "203.0.113.1", Remote: "198.51.100.1", Ttl: 64},
	}

	var sawMismatch bool
	for _, check := range parameterChecks(context.Background(), desired, observed) {
		if !check.Ok && strings.Contains(check.Detail, "TTL") {
			sawMismatch = true
		}
	}
	if !sawMismatch {
		t.Error("an IPv4 tunnel running with the wrong TTL was reported as verified")
	}
}

// Only the GRE family and ERSPAN carry a GRE key. The other kinds ignore it,
// so a key the form sent for them never appears in the kernel; comparing it
// made every IPIP, SIT and BareUDP tunnel fail verification and roll back.
func TestKeysAreOnlyComparedForKindsThatCarryOne(t *testing.T) {
	key := uint32(42)
	for _, kind := range []string{link.KindIPIP, link.KindSIT, link.KindBareUDP} {
		desired := link.TunnelSpec{
			Name: "t-1", Kind: kind,
			Local: "203.0.113.1", Remote: "198.51.100.1", Ttl: 255, Mtu: 1472,
			IKey: &key, OKey: &key,
		}
		observed := link.Link{
			Name: "t-1", MTU: 1472,
			Tunnel: &link.TunnelAttrs{Local: "203.0.113.1", Remote: "198.51.100.1", Ttl: 255},
		}

		for _, check := range parameterChecks(context.Background(), desired, observed) {
			if !check.Ok && (strings.Contains(check.Detail, "key") || strings.Contains(check.Detail, "Key")) {
				t.Errorf("%s: a key that the kernel never carries was compared: %s", kind, check.Detail)
			}
		}
	}
}

// The GRE family still compares its keys: a real key mismatch must be reported.
func TestARealGreKeyMismatchIsStillReported(t *testing.T) {
	desired := uint32(42)
	actual := uint32(7)
	spec := link.TunnelSpec{
		Name: "gre-1", Kind: link.KindGRE,
		Local: "203.0.113.1", Remote: "198.51.100.1", Ttl: 255, Mtu: 1472,
		IKey: &desired, OKey: &desired,
	}
	observed := link.Link{
		Name: "gre-1", MTU: 1472,
		Tunnel: &link.TunnelAttrs{
			Local: "203.0.113.1", Remote: "198.51.100.1", Ttl: 255,
			IKey: &actual, OKey: &actual,
		},
	}

	var sawMismatch bool
	for _, check := range parameterChecks(context.Background(), spec, observed) {
		if !check.Ok && strings.Contains(check.Detail, "key") {
			sawMismatch = true
		}
	}
	if !sawMismatch {
		t.Error("a GRE tunnel running with the wrong key was reported as verified")
	}
}

// ERSPAN is a GRE variant and carries the same key, so it is compared like the
// GRE family. Both a matching key and a real mismatch are asserted: skipping
// the field entirely would also pass a "no mismatch" check.
func TestErspanKeysAreCompared(t *testing.T) {
	desired := uint32(7)
	other := uint32(8)
	version, index := 1, 42
	spec := link.TunnelSpec{
		Name: "erspan-1", Kind: link.KindERSPAN,
		Local: "203.0.113.10", Remote: "198.51.100.20", Ttl: 255, Mtu: 1472,
		ErspanVersion: &version, ErspanIndex: &index,
		IKey: &desired, OKey: &desired,
	}
	observed := link.Link{
		Name: "erspan-1", MTU: 1472,
		Tunnel: &link.TunnelAttrs{
			Local: "203.0.113.10", Remote: "198.51.100.20", Ttl: 255,
			ErspanVersion: &version, ErspanIndex: &index,
			IKey: &desired, OKey: &desired,
		},
	}
	for _, check := range parameterChecks(context.Background(), spec, observed) {
		if !check.Ok && strings.Contains(check.Detail, "key") {
			t.Errorf("a matching ERSPAN key was reported as a mismatch: %s", check.Detail)
		}
	}

	observed.Tunnel.IKey = &other
	observed.Tunnel.OKey = &other
	var sawMismatch bool
	for _, check := range parameterChecks(context.Background(), spec, observed) {
		if !check.Ok && strings.Contains(check.Detail, "key") {
			sawMismatch = true
		}
	}
	if !sawMismatch {
		t.Error("an ERSPAN tunnel running with the wrong key was reported as verified")
	}
}

// A request that leaves an ERSPAN field unset must not be compared against the
// value the kernel chose for it. The real attributes for an ERSPAN v1 tunnel
// read back as `{"erspan_ver":1,"erspan_index":0,"erspan_dir":"ingress",
// "erspan_hwid":"0x0"}`; none of those was asked for, so none may be reported
// as a mismatch.
func TestVerificationIgnoresErspanDefaultsTheRequestDidNotSet(t *testing.T) {
	desired := link.TunnelSpec{
		Name: "erspan-1", Kind: link.KindERSPAN,
		Local: "203.0.113.10", Remote: "198.51.100.20", Ttl: 255, Mtu: 1472,
	}
	version, index, hwid := 1, 0, 0
	observed := link.Link{
		Name: "erspan-1", MTU: 1472,
		Tunnel: &link.TunnelAttrs{
			Local: "203.0.113.10", Remote: "198.51.100.20", Ttl: 255,
			ErspanVersion: &version, ErspanIndex: &index,
			ErspanDirection: "ingress", ErspanHardwareID: &hwid,
		},
	}

	for _, check := range parameterChecks(context.Background(), desired, observed) {
		if !check.Ok {
			t.Errorf("an unset ERSPAN field was compared against the kernel default: %s", check.Detail)
		}
	}
}

// The effective ERSPAN version decides which fields exist. With no version in
// the request, the kernel's own version is what says whether an index is
// carried: a v2 tunnel has none, so a stale stored index must not be compared.
func TestErspanVersionUnsetUsesTheKernelsVersion(t *testing.T) {
	index := 42
	desired := link.TunnelSpec{
		Name: "erspan-1", Kind: link.KindERSPAN,
		Local: "203.0.113.10", Remote: "198.51.100.20", Ttl: 255, Mtu: 1472,
		ErspanIndex: &index,
	}
	version, emptyIndex, hwid := 2, 0, 3
	observed := link.Link{
		Name: "erspan-1", MTU: 1472,
		Tunnel: &link.TunnelAttrs{
			Local: "203.0.113.10", Remote: "198.51.100.20", Ttl: 255,
			ErspanVersion: &version, ErspanIndex: &emptyIndex,
			ErspanDirection: "egress", ErspanHardwareID: &hwid,
		},
	}
	for _, check := range parameterChecks(context.Background(), desired, observed) {
		if !check.Ok {
			t.Errorf("a v2 tunnel was compared against the v1-only index: %s", check.Detail)
		}
	}

	// A v1 kernel does carry the index, so a wrong one is still reported.
	version = 1
	observed.Tunnel.ErspanVersion = &version
	observed.Tunnel.ErspanIndex = &emptyIndex
	var sawMismatch bool
	for _, check := range parameterChecks(context.Background(), desired, observed) {
		if !check.Ok && strings.Contains(check.Detail, "index") {
			sawMismatch = true
		}
	}
	if !sawMismatch {
		t.Error("a v1 ERSPAN tunnel with the wrong index was reported as verified")
	}
}

// BareUDP defaults are not requested values either. The real attributes of a
// tunnel created with only `dstport 4556` read back as `{"dstport":4556,
// "srcportmin":0,"ethertype":"ip"}`; comparing the unset source port and
// ethertype failed every such tunnel.
func TestVerificationIgnoresBareUDPDefaultsTheRequestDidNotSet(t *testing.T) {
	port := 4556
	desired := link.TunnelSpec{
		Name: "bareudp-1", Kind: link.KindBareUDP, Mtu: 1472,
		BareUDPPort: &port,
	}
	srcPort := 0
	observed := link.Link{
		Name: "bareudp-1", MTU: 1472,
		Tunnel: &link.TunnelAttrs{
			BareUDPPort: &port, BareUDPSrcPort: &srcPort, BareUDPEtherType: "ip",
		},
	}
	for _, check := range parameterChecks(context.Background(), desired, observed) {
		if !check.Ok {
			t.Errorf("an unset BareUDP field was compared against the kernel default: %s", check.Detail)
		}
	}
}

// srcportmin 0 means "unset" to iproute2, and the kernel may report either 0 or
// no number at all. The two forms describe the same interface.
func TestBareUDPSourcePortZeroIsEquivalentToUnset(t *testing.T) {
	port := 4556
	zero := 0
	cases := []struct {
		name            string
		desired, actual *int
	}{
		{"zero against absent", &zero, nil},
		{"zero against zero", &zero, &zero},
		{"absent against zero", nil, &zero},
	}
	for _, tc := range cases {
		desired := link.TunnelSpec{
			Name: "bareudp-1", Kind: link.KindBareUDP, Mtu: 1472,
			BareUDPPort: &port, BareUDPSrcPort: tc.desired,
		}
		observed := link.Link{
			Name: "bareudp-1", MTU: 1472,
			Tunnel: &link.TunnelAttrs{BareUDPPort: &port, BareUDPSrcPort: tc.actual},
		}
		for _, check := range parameterChecks(context.Background(), desired, observed) {
			if !check.Ok {
				t.Errorf("%s: %s", tc.name, check.Detail)
			}
		}
	}
}

// iproute2 prints the ethertype by name for the well-known values; the panel
// stores and sends the hexadecimal form. The two are the same ethertype.
func TestBareUDPEtherTypeNamesAndHexAreEquivalent(t *testing.T) {
	port := 4556
	cases := []struct{ requested, actual string }{
		{"0x0800", "ip"},
		{"0x86dd", "ipv6"},
		{"0x8847", "mpls_uc"},
		{"0x8848", "mpls_mc"},
		{"0x8847", "0x8847"},
	}
	for _, tc := range cases {
		desired := link.TunnelSpec{
			Name: "bareudp-1", Kind: link.KindBareUDP, Mtu: 1472,
			BareUDPPort: &port, BareUDPEtherType: tc.requested,
		}
		observed := link.Link{
			Name: "bareudp-1", MTU: 1472,
			Tunnel: &link.TunnelAttrs{BareUDPPort: &port, BareUDPEtherType: tc.actual},
		}
		for _, check := range parameterChecks(context.Background(), desired, observed) {
			if !check.Ok {
				t.Errorf("%s read back as %s was reported as a mismatch: %s", tc.requested, tc.actual, check.Detail)
			}
		}
	}

	desired := link.TunnelSpec{
		Name: "bareudp-1", Kind: link.KindBareUDP, Mtu: 1472,
		BareUDPPort: &port, BareUDPEtherType: "0x88be",
	}
	observed := link.Link{
		Name: "bareudp-1", MTU: 1472,
		Tunnel: &link.TunnelAttrs{BareUDPPort: &port, BareUDPEtherType: "mpls_uc"},
	}
	var sawMismatch bool
	for _, check := range parameterChecks(context.Background(), desired, observed) {
		if !check.Ok && strings.Contains(check.Detail, "ethertype") {
			sawMismatch = true
		}
	}
	if !sawMismatch {
		t.Error("a BareUDP tunnel with the wrong ethertype was reported as verified")
	}
}

// BareUDP has no local/remote pair and no TTL: iproute2 rejects them, so
// link.CreateArgs never writes them. Verification compared the requested
// values against the empty ones the kernel reports and failed every BareUDP
// tunnel, rolling the apply back.
func TestBareUDPIsNotVerifiedAgainstUnwrittenEndpointsOrTtl(t *testing.T) {
	port, srcPort := 4556, 4557
	desired := link.TunnelSpec{
		Name: "bareudp-1", Kind: link.KindBareUDP,
		Local: "203.0.113.10", Remote: "198.51.100.20", Ttl: 255, Mtu: 1472,
		BareUDPPort: &port, BareUDPSrcPort: &srcPort, BareUDPEtherType: "0x88be",
	}
	observed := link.Link{
		Name: "bareudp-1", MTU: 1472,
		Tunnel: &link.TunnelAttrs{
			BareUDPPort: &port, BareUDPSrcPort: &srcPort, BareUDPEtherType: "0x88be",
		},
	}

	for _, check := range parameterChecks(context.Background(), desired, observed) {
		if !check.Ok {
			t.Errorf("a BareUDP tunnel was verified against attributes it never carries: %s", check.Detail)
		}
	}
}

// ERSPAN v2 has no session index: link.CreateArgs does not write one for it, so
// verification must not compare the stored index. The version, direction and
// hardware identifier are still carried and still compared.
func TestErspanV2IsNotVerifiedAgainstTheUnwrittenIndex(t *testing.T) {
	version, index, hwid := 2, 7, 3
	desired := link.TunnelSpec{
		Name: "erspan-2", Kind: link.KindERSPAN,
		Local: "203.0.113.10", Remote: "198.51.100.20", Ttl: 255, Mtu: 1472,
		ErspanVersion: &version, ErspanIndex: &index,
		ErspanDirection: "egress", ErspanHardwareID: &hwid,
	}
	observed := link.Link{
		Name: "erspan-2", MTU: 1472,
		Tunnel: &link.TunnelAttrs{
			Local: "203.0.113.10", Remote: "198.51.100.20", Ttl: 255,
			ErspanVersion: &version, ErspanDirection: "egress", ErspanHardwareID: &hwid,
		},
	}

	for _, check := range parameterChecks(context.Background(), desired, observed) {
		if !check.Ok {
			t.Errorf("an ERSPAN v2 tunnel was verified against an index it never carries: %s", check.Detail)
		}
	}

	// A real direction mismatch must still be reported for v2.
	other := "ingress"
	observed.Tunnel.ErspanDirection = other
	var sawMismatch bool
	for _, check := range parameterChecks(context.Background(), desired, observed) {
		if !check.Ok && strings.Contains(check.Detail, "direction") {
			sawMismatch = true
		}
	}
	if !sawMismatch {
		t.Error("an ERSPAN v2 tunnel with the wrong direction was reported as verified")
	}
}

// ERSPAN v1 carries the session index but has no direction or hardware
// identifier, so those two are not compared; the index still is.
func TestErspanV1IsVerifiedAgainstItsIndexOnly(t *testing.T) {
	version, index, hwid := 1, 42, 3
	desired := link.TunnelSpec{
		Name: "erspan-1", Kind: link.KindERSPAN,
		Local: "203.0.113.10", Remote: "198.51.100.20", Ttl: 255, Mtu: 1472,
		ErspanVersion: &version, ErspanIndex: &index,
		ErspanDirection: "egress", ErspanHardwareID: &hwid,
	}
	observed := link.Link{
		Name: "erspan-1", MTU: 1472,
		Tunnel: &link.TunnelAttrs{
			Local: "203.0.113.10", Remote: "198.51.100.20", Ttl: 255,
			ErspanVersion: &version, ErspanIndex: &index,
		},
	}

	for _, check := range parameterChecks(context.Background(), desired, observed) {
		if !check.Ok {
			t.Errorf("an ERSPAN v1 tunnel was verified against attributes it never carries: %s", check.Detail)
		}
	}

	// The v1 index is carried, so a real mismatch must still be reported.
	wrong := 43
	observed.Tunnel.ErspanIndex = &wrong
	var sawMismatch bool
	for _, check := range parameterChecks(context.Background(), desired, observed) {
		if !check.Ok && strings.Contains(check.Detail, "index") {
			sawMismatch = true
		}
	}
	if !sawMismatch {
		t.Error("an ERSPAN v1 tunnel with the wrong index was reported as verified")
	}
}
