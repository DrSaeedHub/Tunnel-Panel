package tunnel

import (
	"context"
	"strings"
	"testing"

	"github.com/drs/gre-panel/internal/link"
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

// Only the GRE family carries a GRE key. The other kinds ignore it, so a key
// the form sent for them never appears in the kernel; comparing it made every
// IPIP, SIT, ERSPAN and BareUDP tunnel fail verification and roll back.
func TestKeysAreOnlyComparedForTheGrefamily(t *testing.T) {
	key := uint32(42)
	for _, kind := range []string{link.KindIPIP, link.KindSIT, link.KindERSPAN, link.KindBareUDP} {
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
