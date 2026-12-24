package link

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"

	"github.com/vishvananda/netlink"
)

// GRE flag bits carried in IFLA_GRE_IFLAGS and IFLA_GRE_OFLAGS. They are
// restated here rather than imported from the netlink library's nl subpackage
// so this file depends only on the library's public surface.
const (
	greFlagChecksum uint16 = 0x8000
	greFlagKey      uint16 = 0x2000
	greFlagSequence uint16 = 0x1000
)

// tosInherit is the value the kernel uses for "copy the inner TOS", which
// iproute2 spells "inherit".
const tosInherit uint8 = 1

// tunnelAttrsOf extracts the tunnel attributes from a link, or nil when the
// link is not a tunnel this package can read back through netlink.
//
// The netlink library models the four kinds differently: GRE and GRETAP have
// their own types, IPIP and SIT are Iptun/Sittun, BareUDP is BareUDP, and
// ERSPAN falls out as a GenericLink because the library does not parse its
// IFLA_INFO_DATA. The first four are decoded here; ERSPAN returns nil, which
// makes Get signal ErrUnsupported so the caller re-reads it through `ip -d -j`,
// whose parser does understand the ERSPAN block.
func tunnelAttrsOf(l netlink.Link) *TunnelAttrs {
	switch t := l.(type) {
	case *netlink.Gretun:
		return greAttrs(t.Local, t.Remote, int(t.Ttl), t.Tos, t.PMtuDisc,
			t.IKey, t.OKey, t.IFlags, t.OFlags, t.Link, IsIPv6Kind(l.Type()))
	case *netlink.Gretap:
		return greAttrs(t.Local, t.Remote, int(t.Ttl), t.Tos, t.PMtuDisc,
			t.IKey, t.OKey, t.IFlags, t.OFlags, t.Link, IsIPv6Kind(l.Type()))
	case *netlink.Iptun:
		return greAttrs(t.Local, t.Remote, int(t.Ttl), t.Tos, t.PMtuDisc,
			0, 0, 0, 0, t.Link, false)
	case *netlink.Sittun:
		return greAttrs(t.Local, t.Remote, int(t.Ttl), t.Tos, t.PMtuDisc,
			0, 0, 0, 0, t.Link, false)
	case *netlink.BareUDP:
		return bareUDPAttrs(t)
	}
	return nil
}

// bareUDPAttrs reads the [BareUDP] attributes. The destination port is
// mandatory; the source-port minimum and ethertype are reported only when the
// kernel carries a non-zero value, matching the `ip -j` reader.
func bareUDPAttrs(t *netlink.BareUDP) *TunnelAttrs {
	attrs := &TunnelAttrs{}
	port := int(t.Port)
	attrs.BareUDPPort = &port
	if t.SrcPortMin != 0 {
		src := int(t.SrcPortMin)
		attrs.BareUDPSrcPort = &src
	}
	if t.EtherType != 0 {
		attrs.BareUDPEtherType = fmt.Sprintf("0x%04x", t.EtherType)
	}
	return attrs
}

func greAttrs(local, remote net.IP, ttl int, tos, pmtudisc uint8,
	ikey, okey uint32, iflags, oflags uint16, bindIndex uint32, ipv6 bool) *TunnelAttrs {

	attrs := &TunnelAttrs{
		Local:              ipString(local),
		Remote:             ipString(remote),
		Ttl:                ttl,
		Tos:                tosString(tos),
		HasInputChecksum:   iflags&greFlagChecksum != 0,
		HasOutputChecksum:  oflags&greFlagChecksum != 0,
		HasInputSequence:   iflags&greFlagSequence != 0,
		HasOutputSequence:  oflags&greFlagSequence != 0,
		IsPathMtuDiscovery: pmtudisc != 0,
	}
	if iflags&greFlagKey != 0 {
		key := ikey
		attrs.IKey = &key
	}
	if oflags&greFlagKey != 0 {
		key := okey
		attrs.OKey = &key
	}
	if bindIndex != 0 {
		if dev, err := netlink.LinkByIndex(int(bindIndex)); err == nil {
			attrs.BindDevice = dev.Attrs().Name
		}
	}
	if ipv6 {
		hop := ttl
		attrs.HopLimit = &hop
	}
	return attrs
}

func ipString(ip net.IP) string {
	if len(ip) == 0 || ip.IsUnspecified() {
		return ""
	}
	if parsed, ok := netip.AddrFromSlice(ip); ok {
		return parsed.Unmap().String()
	}
	return ip.String()
}

func tosString(tos uint8) string {
	if tos == tosInherit || tos == 0 {
		return "inherit"
	}
	return "0x" + strconv.FormatUint(uint64(tos), 16)
}

// needsIPFallback reports whether a link observed through netlink is a tunnel
// whose attributes this path could not decode. Get then returns ErrUnsupported
// so the fallback manager re-reads the same interface through `ip -d -j`, which
// understands every tunnel kind this panel creates.
func needsIPFallback(l Link) bool {
	return IsTunnelKind(l.Kind) && l.Tunnel == nil
}
