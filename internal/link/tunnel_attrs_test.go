package link

import (
	"context"
	"net"
	"testing"

	"github.com/vishvananda/netlink"
)

// CR-002: netlink models IPIP, SIT, ERSPAN and BareUDP with types tunnelAttrsOf
// previously ignored, so a verified apply saw Tunnel == nil and rolled back.
// These tests pin the decoding of the types the library does carry (IPIP, SIT,
// BareUDP) and the decision that an undecodable tunnel (ERSPAN, a GenericLink)
// must make Get fall back to `ip -d -j`.

func TestTunnelAttrsOfDecodesIPIP(t *testing.T) {
	link := &netlink.Iptun{
		Local:    net.ParseIP("203.0.113.10"),
		Remote:   net.ParseIP("198.51.100.20"),
		Ttl:      64,
		Tos:      0x10,
		PMtuDisc: 1,
	}
	got := tunnelAttrsOf(link)
	if got == nil {
		t.Fatal("an IPIP tunnel was not decoded")
	}
	if got.Local != "203.0.113.10" || got.Remote != "198.51.100.20" {
		t.Fatalf("endpoints = %q -> %q", got.Local, got.Remote)
	}
	if got.Ttl != 64 {
		t.Fatalf("ttl = %d, want 64", got.Ttl)
	}
	if got.Tos != "0x10" {
		t.Fatalf("tos = %q, want 0x10", got.Tos)
	}
	if !got.IsPathMtuDiscovery {
		t.Fatal("pmtudisc was not carried through")
	}
	if got.IKey != nil || got.OKey != nil {
		t.Fatalf("IPIP has no GRE keys, got ikey=%v okey=%v", got.IKey, got.OKey)
	}
}

func TestTunnelAttrsOfDecodesSIT(t *testing.T) {
	link := &netlink.Sittun{
		Local:    net.ParseIP("203.0.113.10"),
		Remote:   net.ParseIP("198.51.100.20"),
		Ttl:      32,
		Tos:      1,
		PMtuDisc: 0,
	}
	got := tunnelAttrsOf(link)
	if got == nil {
		t.Fatal("a SIT tunnel was not decoded")
	}
	if got.Local != "203.0.113.10" || got.Remote != "198.51.100.20" {
		t.Fatalf("endpoints = %q -> %q", got.Local, got.Remote)
	}
	if got.Ttl != 32 {
		t.Fatalf("ttl = %d, want 32", got.Ttl)
	}
	if got.Tos != "inherit" {
		t.Fatalf("tos = %q, want inherit", got.Tos)
	}
	if got.IsPathMtuDiscovery {
		t.Fatal("pmtudisc 0 must decode as disabled")
	}
}

func TestTunnelAttrsOfDecodesBareUDP(t *testing.T) {
	link := &netlink.BareUDP{Port: 4556, SrcPortMin: 4557, EtherType: 0x88be}
	got := tunnelAttrsOf(link)
	if got == nil {
		t.Fatal("a BareUDP tunnel was not decoded")
	}
	if got.BareUDPPort == nil || *got.BareUDPPort != 4556 {
		t.Fatalf("dstport = %v, want 4556", got.BareUDPPort)
	}
	if got.BareUDPSrcPort == nil || *got.BareUDPSrcPort != 4557 {
		t.Fatalf("srcportmin = %v, want 4557", got.BareUDPSrcPort)
	}
	if got.BareUDPEtherType != "0x88be" {
		t.Fatalf("ethertype = %q, want 0x88be", got.BareUDPEtherType)
	}
}

func TestTunnelAttrsOfBareUDPOmitsAbsentOptionalFields(t *testing.T) {
	link := &netlink.BareUDP{Port: 4556, SrcPortMin: 0, EtherType: 0x0800}
	got := tunnelAttrsOf(link)
	if got == nil {
		t.Fatal("a BareUDP tunnel was not decoded")
	}
	if got.BareUDPPort == nil || *got.BareUDPPort != 4556 {
		t.Fatalf("dstport = %v, want 4556", got.BareUDPPort)
	}
	if got.BareUDPSrcPort != nil {
		t.Fatalf("an unset srcportmin must stay nil, got %v", *got.BareUDPSrcPort)
	}
	if got.BareUDPEtherType != "0x0800" {
		t.Fatalf("ethertype = %q, want 0x0800", got.BareUDPEtherType)
	}
}

func TestTunnelAttrsOfLeavesErspanUndecoded(t *testing.T) {
	// The netlink library parses an ERSPAN device only as a GenericLink and
	// never reads its IFLA_INFO_DATA, so there is nothing to decode here.
	got := tunnelAttrsOf(&netlink.GenericLink{LinkType: "erspan"})
	if got != nil {
		t.Fatalf("an ERSPAN GenericLink must decode to nil, got %+v", got)
	}
}

func TestNeedsIPFallbackForUndecodableTunnels(t *testing.T) {
	cases := []struct {
		name string
		link Link
		want bool
	}{
		{"erspan with no attributes", Link{Kind: KindERSPAN}, true},
		{"decoded GRE", Link{Kind: KindGRE, Tunnel: &TunnelAttrs{}}, false},
		{"plain device", Link{Kind: "device"}, false},
		{"non-tunnel with nil tunnel", Link{Kind: "bridge"}, false},
	}
	for _, tc := range cases {
		if got := needsIPFallback(tc.link); got != tc.want {
			t.Errorf("%s: needsIPFallback = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// getUnsupportedManager models a primary that cannot decode a tunnel: its Get
// reports ErrUnsupported, as Netlink.Get does for an ERSPAN device.
type getUnsupportedManager struct{ *Fake }

func (g getUnsupportedManager) Get(context.Context, string) (Link, error) {
	return Link{}, ErrUnsupported
}

func TestFallbackGetRereadsAnUndecodableTunnel(t *testing.T) {
	ctx := context.Background()
	secondary := NewFake()
	secondary.AddLink(Link{
		Name:   "erspan-a-1",
		Kind:   KindERSPAN,
		Tunnel: &TunnelAttrs{},
	})

	fb := NewFallback(getUnsupportedManager{NewFake()}, secondary)
	got, err := fb.Get(ctx, "erspan-a-1")
	if err != nil {
		t.Fatalf("the fallback did not re-read the tunnel: %v", err)
	}
	if got.Tunnel == nil {
		t.Fatal("the fallback returned an ERSPAN link without tunnel attributes")
	}
	if got.Kind != KindERSPAN {
		t.Fatalf("kind = %q, want erspan", got.Kind)
	}
}
