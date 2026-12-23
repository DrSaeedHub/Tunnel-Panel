//go:build linux

package link

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/drs/gre-panel/internal/audit"
	"github.com/drs/gre-panel/internal/i18n"
)

// netlinkErr maps common kernel/netlink errors to human-readable messages.
func netlinkErr(ctx context.Context, operation string, err error) error {
	if err == nil {
		return nil
	}
	var unixErr unix.Errno
	if errors.As(err, &unixErr) {
		switch unixErr {
		case unix.EINVAL:
			return i18n.Errorf(ctx, "%s: invalid argument (MTU too large, key out of range, or unsupported attribute)", operation)
		case unix.ENOSPC:
			return i18n.Errorf(ctx, "%s: no space left (too many tunnels or routing table full)", operation)
		case unix.ENOBUFS:
			return i18n.Errorf(ctx, "%s: kernel buffer space exhausted", operation)
		case unix.EPERM:
			return i18n.Errorf(ctx, "%s: permission denied (need CAP_NET_ADMIN)", operation)
		case unix.EEXIST:
			return i18n.Errorf(ctx, "%s: already exists", operation)
		case unix.ENODEV:
			return i18n.Errorf(ctx, "%s: no such device", operation)
		case unix.ENOENT:
			return i18n.Errorf(ctx, "%s: not found", operation)
		case unix.EADDRNOTAVAIL:
			return i18n.Errorf(ctx, "%s: address not available", operation)
		case unix.EADDRINUSE:
			return i18n.Errorf(ctx, "%s: address already in use", operation)
		case unix.EOPNOTSUPP:
			return i18n.Errorf(ctx, "%s: operation not supported (kernel module missing or kernel too old)", operation)
		case unix.EPROTO:
			return i18n.Errorf(ctx, "%s: protocol error", operation)
		}
	}
	// Check for netlink.LinkNotFoundError
	var notFound netlink.LinkNotFoundError
	if errors.As(err, &notFound) {
		return i18n.Errorf(ctx, "%s: interface not found", operation)
	}
	return i18n.Errorf(ctx, "%s: %w", operation, err)
}

// Netlink is the primary LinkManager (§8.1). It talks to the kernel directly,
// so it spawns no process, returns typed errors, and cannot be confused by a
// change in the output format of a command.
//
// Where the library cannot express an attribute — a firewall mark, ignore-df,
// or the IPv6 GRE variants — it returns ErrUnsupported so the caller falls back
// to the `ip` implementation rather than silently creating a different tunnel
// from the one that was asked for.
type Netlink struct{}

// NewNetlink returns the netlink-backed manager.
func NewNetlink() *Netlink { return &Netlink{} }

// Name identifies the implementation.
func (n *Netlink) Name() string { return ManagerNetlink }

// Capabilities probes whether netlink is usable here and reports which tunnel
// types this path can serve.
//
// What it reports is said in the panel's language, because the interface it
// implements is not handed a request.
func (n *Netlink) Capabilities() Capabilities {
	available := true
	detail := i18n.P("direct netlink, no process is spawned")
	if err := probeNetlink(); err != nil {
		available = false
		detail = err.Error()
	}

	types := map[string]TypeSupport{}
	for _, kind := range TunnelKinds() {
		candidates := TunnelManagerCandidates(kind)
		if IsIPv6Kind(kind) {
			types[kind] = TypeSupport{
				Manager: ManagerIP, Candidates: candidates, State: CapabilityUnknown,
				Note: i18n.P("served through the ip command, because netlink library coverage of the " +
					"IPv6 GRE variants and their encapsulation limit and flow label is incomplete"),
			}
			continue
		}
		if !IsGREFamilyKind(kind) && kind != KindIPIP && kind != KindSIT {
			types[kind] = TypeSupport{
				Manager: ManagerIP, Candidates: candidates, State: CapabilityUnknown,
				Note: i18n.P("served through the ip command, because the netlink library does not carry " +
					"this tunnel type"),
			}
			continue
		}
		state := CapabilitySupported
		if !available {
			state = CapabilityUnknown
		}
		types[kind] = TypeSupport{
			Supported: available, Manager: ManagerNetlink, Candidates: candidates, State: state,
		}
	}
	return Capabilities{
		Name: ManagerNetlink, Available: available, Detail: detail,
		TunnelTypes: types, Events: available, Statistics: available,
	}
}

// unsupported reports the attributes of a specification this path cannot
// express, so the caller can fall back rather than create the wrong tunnel.
func unsupported(ctx context.Context, spec TunnelSpec) error {
	switch {
	case IsIPv6Kind(spec.Kind):
		return i18n.Errorf(ctx, "%w: the netlink library does not carry the IPv6 GRE attributes", ErrUnsupported)
	case !IsGREFamilyKind(spec.Kind) && spec.Kind != KindIPIP && spec.Kind != KindSIT:
		// IPIP and SIT are carried by the library via netlink.Iptun/netlink.Sittun;
		// everything else falls back to the ip command.
		return i18n.Errorf(ctx, "%w: the netlink library does not carry the %s tunnel type", ErrUnsupported, spec.Kind)
	case spec.FwMark != nil:
		return i18n.Errorf(ctx, "%w: the netlink library does not carry the tunnel firewall mark", ErrUnsupported)
	case spec.IsIgnoreDf:
		return i18n.Errorf(ctx, "%w: the netlink library does not carry the ignore-df attribute", ErrUnsupported)
	case (spec.Kind == KindIPIP || spec.Kind == KindSIT) && (spec.IKey != nil || spec.OKey != nil):
		// Iptun and Sittun carry no key fields, so a key cannot be expressed.
		return i18n.Errorf(ctx, "%w: the netlink library does not carry tunnel keys for %s", ErrUnsupported, spec.Kind)
	case spec.IKey != nil && *spec.IKey == 0, spec.OKey != nil && *spec.OKey == 0:
		// The library treats a zero key as "no key", so an explicit key of zero
		// cannot be distinguished from its absence on this path.
		return i18n.Errorf(ctx, "%w: the netlink library cannot express an explicit GRE key of 0", ErrUnsupported)
	}
	return nil
}

func (n *Netlink) Create(ctx context.Context, spec TunnelSpec) error {
	if err := unsupported(ctx, spec); err != nil {
		return err
	}
	local, err := parseIP(spec.Local)
	if err != nil {
		return i18n.Errorf(ctx, "local endpoint %q is not an IP address: %w", spec.Local, err)
	}
	remote, err := parseIP(spec.Remote)
	if err != nil {
		return i18n.Errorf(ctx, "remote endpoint %q is not an IP address: %w", spec.Remote, err)
	}

	attrs := netlink.NewLinkAttrs()
	attrs.Name = spec.Name
	if spec.Mtu > 0 {
		attrs.MTU = spec.Mtu
	}
	if spec.TxQueueLength != nil {
		attrs.TxQLen = *spec.TxQueueLength
	} else {
		attrs.TxQLen = -1 // leave the kernel default alone
	}

	var bindIndex uint32
	if spec.BindDevice != "" {
		dev, err := netlink.LinkByName(spec.BindDevice)
		if err != nil {
			return i18n.Errorf(ctx, "bind device %q: %w", spec.BindDevice, err)
		}
		bindIndex = uint32(dev.Attrs().Index)
	}

	iflags, oflags := greFlags(spec)
	tos, err := parseTos(ctx, spec.Tos)
	if err != nil {
		return err
	}
	var pmtudisc uint8
	if spec.IsPathMtuDiscovery {
		pmtudisc = 1
	}

	var link netlink.Link
	switch spec.Kind {
	case KindIPIP:
		link = &netlink.Iptun{
			LinkAttrs: attrs, Local: local, Remote: remote,
			Ttl: uint8(spec.Ttl), Tos: tos, PMtuDisc: pmtudisc, Link: bindIndex,
		}
	case KindSIT:
		link = &netlink.Sittun{
			LinkAttrs: attrs, Local: local, Remote: remote,
			Ttl: uint8(spec.Ttl), Tos: tos, PMtuDisc: pmtudisc, Link: bindIndex,
		}
	case KindGRE:
		link = &netlink.Gretun{
			LinkAttrs: attrs, Local: local, Remote: remote,
			Ttl: uint8(spec.Ttl), Tos: tos, PMtuDisc: pmtudisc,
			IKey: keyValue(spec.IKey), OKey: keyValue(spec.OKey),
			IFlags: iflags, OFlags: oflags, Link: bindIndex,
		}
	case KindGRETAP:
		link = &netlink.Gretap{
			LinkAttrs: attrs, Local: local, Remote: remote,
			Ttl: uint8(spec.Ttl), Tos: tos, PMtuDisc: pmtudisc,
			IKey: keyValue(spec.IKey), OKey: keyValue(spec.OKey),
			IFlags: iflags, OFlags: oflags, Link: bindIndex,
		}
	default:
		return i18n.Errorf(ctx, "%w: tunnel kind %q", ErrUnsupported, spec.Kind)
	}

	trace(ctx, fmt.Sprintf("LinkAdd %s type %s local %s remote %s",
		spec.Name, spec.Kind, spec.Local, spec.Remote), nil)
	if err := netlink.LinkAdd(link); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return fmt.Errorf("%w: %s", ErrExists, spec.Name)
		}
		return netlinkErr(ctx, "creating "+spec.Name, err)
	}
	return nil
}

func greFlags(spec TunnelSpec) (iflags, oflags uint16) {
	if spec.IKey != nil {
		iflags |= greFlagKey
	}
	if spec.OKey != nil {
		oflags |= greFlagKey
	}
	if spec.HasInputChecksum {
		iflags |= greFlagChecksum
	}
	if spec.HasOutputChecksum {
		oflags |= greFlagChecksum
	}
	if spec.HasInputSequence {
		iflags |= greFlagSequence
	}
	if spec.HasOutputSequence {
		oflags |= greFlagSequence
	}
	return iflags, oflags
}

func keyValue(key *uint32) uint32 {
	if key == nil {
		return 0
	}
	return *key
}

// parseIP reads an endpoint. The caller names which one failed, in a sentence
// of its own.
func parseIP(s string) (net.IP, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return nil, err
	}
	return net.IP(addr.AsSlice()), nil
}

// parseTos converts the stored TOS value. "inherit" is the kernel's flag value
// 1; anything else is a decimal or 0x-prefixed byte.
func parseTos(ctx context.Context, tos string) (uint8, error) {
	tos = strings.TrimSpace(tos)
	if tos == "" || tos == "inherit" {
		return tosInherit, nil
	}
	base := 10
	if strings.HasPrefix(tos, "0x") || strings.HasPrefix(tos, "0X") {
		tos, base = tos[2:], 16
	}
	n, err := strconv.ParseUint(tos, base, 8)
	if err != nil {
		return 0, i18n.Errorf(ctx, "type of service %q must be \"inherit\" or a byte value: %w", tos, err)
	}
	return uint8(n), nil
}

func (n *Netlink) Delete(ctx context.Context, name string) error {
	l, err := netlink.LinkByName(name)
	if err != nil {
		if isLinkNotFound(err) {
			return nil // already gone, which is the requested end state
		}
		return netlinkErr(ctx, "looking up "+name, err)
	}
	trace(ctx, "LinkDel "+name, nil)
	if err := netlink.LinkDel(l); err != nil {
		return netlinkErr(ctx, "deleting "+name, err)
	}
	return nil
}

func (n *Netlink) SetMTU(ctx context.Context, name string, mtu int) error {
	l, err := n.byName(ctx, name)
	if err != nil {
		return err
	}
	trace(ctx, fmt.Sprintf("LinkSetMTU %s %d", name, mtu), nil)
	if err := netlink.LinkSetMTU(l, mtu); err != nil {
		return netlinkErr(ctx, fmt.Sprintf("setting the MTU of %s to %d", name, mtu), err)
	}
	return nil
}

func (n *Netlink) SetTxQueueLength(ctx context.Context, name string, length int) error {
	l, err := n.byName(ctx, name)
	if err != nil {
		return err
	}
	trace(ctx, fmt.Sprintf("LinkSetTxQLen %s %d", name, length), nil)
	if err := netlink.LinkSetTxQLen(l, length); err != nil {
		return netlinkErr(ctx, fmt.Sprintf("setting the transmit queue length of %s", name), err)
	}
	return nil
}

func (n *Netlink) SetUp(ctx context.Context, name string) error {
	l, err := n.byName(ctx, name)
	if err != nil {
		return err
	}
	trace(ctx, "LinkSetUp "+name, nil)
	if err := netlink.LinkSetUp(l); err != nil {
		return netlinkErr(ctx, "bringing "+name+" up", err)
	}
	return nil
}

func (n *Netlink) SetDown(ctx context.Context, name string) error {
	l, err := n.byName(ctx, name)
	if err != nil {
		return err
	}
	trace(ctx, "LinkSetDown "+name, nil)
	if err := netlink.LinkSetDown(l); err != nil {
		return netlinkErr(ctx, "bringing "+name+" down", err)
	}
	return nil
}

func (n *Netlink) AddAddress(ctx context.Context, name string, addr Address) error {
	l, err := n.byName(ctx, name)
	if err != nil {
		return err
	}
	na, err := toNetlinkAddr(ctx, addr)
	if err != nil {
		return err
	}
	trace(ctx, fmt.Sprintf("AddrAdd %s %s", name, addr), nil)
	if err := netlink.AddrAdd(l, na); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return i18n.Errorf(ctx, "%w: %s already has %s", ErrExists, name, addr)
		}
		return netlinkErr(ctx, fmt.Sprintf("adding %s to %s", addr, name), err)
	}
	return nil
}

func (n *Netlink) RemoveAddress(ctx context.Context, name string, addr Address) error {
	l, err := netlink.LinkByName(name)
	if err != nil {
		if isLinkNotFound(err) {
			return nil
		}
		return netlinkErr(ctx, "looking up "+name, err)
	}
	na, err := toNetlinkAddr(ctx, addr)
	if err != nil {
		return err
	}
	trace(ctx, fmt.Sprintf("AddrDel %s %s", name, addr), nil)
	if err := netlink.AddrDel(l, na); err != nil {
		if errors.Is(err, unix.EADDRNOTAVAIL) || errors.Is(err, unix.ENOENT) {
			return nil
		}
		return netlinkErr(ctx, fmt.Sprintf("removing %s from %s", addr, name), err)
	}
	return nil
}

func toNetlinkAddr(ctx context.Context, addr Address) (*netlink.Addr, error) {
	parsed, err := addr.Prefix()
	if err != nil {
		return nil, err
	}
	bits := 32
	if parsed.Addr().Is6() && !parsed.Addr().Is4In6() {
		bits = 128
	}
	na := &netlink.Addr{IPNet: &net.IPNet{
		IP:   net.IP(parsed.Addr().AsSlice()),
		Mask: net.CIDRMask(parsed.Bits(), bits),
	}}
	if addr.NeedsExplicitPeer() {
		peer, err := netip.ParseAddr(addr.Peer)
		if err != nil {
			return nil, i18n.Errorf(ctx, "peer address %q is not an IP address: %w", addr.Peer, err)
		}
		na.Peer = &net.IPNet{IP: net.IP(peer.AsSlice()), Mask: net.CIDRMask(parsed.Bits(), bits)}
	}
	return na, nil
}

func (n *Netlink) byName(ctx context.Context, name string) (netlink.Link, error) {
	l, err := netlink.LinkByName(name)
	if err != nil {
		if isLinkNotFound(err) {
			return nil, fmt.Errorf("%w: %s", ErrNotFound, name)
		}
		return nil, netlinkErr(ctx, "looking up "+name, err)
	}
	return l, nil
}

func isLinkNotFound(err error) bool {
	var notFound netlink.LinkNotFoundError
	return errors.As(err, &notFound) || errors.Is(err, unix.ENODEV)
}

func (n *Netlink) List(ctx context.Context) ([]Link, error) {
	links, err := netlink.LinkList()
	if err != nil {
		return nil, i18n.Errorf(ctx, "listing interfaces: %w", err)
	}
	out := make([]Link, 0, len(links))
	for _, l := range links {
		converted := convertLink(l)
		converted.Addresses = listAddresses(l)
		out = append(out, converted)
	}
	return out, nil
}

func (n *Netlink) Get(ctx context.Context, name string) (Link, error) {
	l, err := n.byName(ctx, name)
	if err != nil {
		return Link{}, err
	}
	converted := convertLink(l)
	converted.Addresses = listAddresses(l)
	// A tunnel the library could model but not describe — ERSPAN arrives as a
	// GenericLink with no IFLA_INFO_DATA — must not be returned with a nil
	// Tunnel, because verification treats that as fatal. Report it as
	// unsupported so the fallback re-reads the same interface through `ip -d -j`.
	if needsIPFallback(converted) {
		return Link{}, i18n.Errorf(ctx, "%w: the netlink library cannot decode the attributes of a %s tunnel",
			ErrUnsupported, converted.Kind)
	}
	return converted, nil
}

func listAddresses(l netlink.Link) []Address {
	addrs, err := netlink.AddrList(l, netlink.FAMILY_ALL)
	if err != nil {
		return nil
	}
	out := make([]Address, 0, len(addrs))
	for _, a := range addrs {
		if a.IPNet == nil {
			continue
		}
		parsed, ok := netip.AddrFromSlice(a.IP)
		if !ok {
			continue
		}
		parsed = parsed.Unmap()
		ones, _ := a.Mask.Size()
		converted := Address{
			Address: parsed.String(), PrefixLength: ones,
			Family: FamilyOf(parsed), Label: a.Label,
			Scope: scopeName(a.Scope),
		}
		if a.Peer != nil && !a.Peer.IP.Equal(a.IP) {
			if peer, ok := netip.AddrFromSlice(a.Peer.IP); ok {
				converted.Peer = peer.Unmap().String()
			}
		}
		out = append(out, converted)
	}
	return out
}

func scopeName(scope int) string {
	switch scope {
	case unix.RT_SCOPE_UNIVERSE:
		return "global"
	case unix.RT_SCOPE_SITE:
		return "site"
	case unix.RT_SCOPE_LINK:
		return "link"
	case unix.RT_SCOPE_HOST:
		return "host"
	case unix.RT_SCOPE_NOWHERE:
		return "nowhere"
	}
	return strconv.Itoa(scope)
}

// convertLink turns a netlink link into the panel's representation. The
// operational state is carried through verbatim: a healthy GRE tunnel reports
// UNKNOWN and nothing here may treat that as a fault (§2).
func convertLink(l netlink.Link) Link {
	a := l.Attrs()
	out := Link{
		Name:        a.Name,
		Index:       a.Index,
		MTU:         a.MTU,
		Kind:        normaliseNetlinkKind(l),
		TxQueueLen:  a.TxQLen,
		OperState:   strings.ToUpper(a.OperState.String()),
		Flags:       flagNames(a),
		IsUp:        a.RawFlags&unix.IFF_UP != 0,
		IsLowerUp:   a.RawFlags&unix.IFF_LOWER_UP != 0,
		IsRunning:   a.RawFlags&unix.IFF_RUNNING != 0,
		MasterIndex: a.MasterIndex,
	}
	if a.HardwareAddr != nil {
		out.HardwareAddr = a.HardwareAddr.String()
	}
	if a.Statistics != nil {
		out.Statistics = &Statistics{
			RxBytes: a.Statistics.RxBytes, TxBytes: a.Statistics.TxBytes,
			RxPackets: a.Statistics.RxPackets, TxPackets: a.Statistics.TxPackets,
			RxErrors: a.Statistics.RxErrors, TxErrors: a.Statistics.TxErrors,
			RxDropped: a.Statistics.RxDropped, TxDropped: a.Statistics.TxDropped,
		}
	}
	out.Tunnel = tunnelAttrsOf(l)
	return out
}

// normaliseNetlinkKind maps the library's type name onto the panel's, so a
// plain NIC is "device" and the loopback is "loopback" whichever manager
// reported it.
func normaliseNetlinkKind(l netlink.Link) string {
	kind := l.Type()
	if kind == "device" {
		if l.Attrs().RawFlags&unix.IFF_LOOPBACK != 0 {
			return "loopback"
		}
		return "device"
	}
	return kind
}

func flagNames(a *netlink.LinkAttrs) []string {
	type flag struct {
		bit  uint32
		name string
	}
	all := []flag{
		{unix.IFF_UP, "UP"},
		{unix.IFF_BROADCAST, "BROADCAST"},
		{unix.IFF_LOOPBACK, "LOOPBACK"},
		{unix.IFF_POINTOPOINT, "POINTOPOINT"},
		{unix.IFF_RUNNING, "RUNNING"},
		{unix.IFF_NOARP, "NOARP"},
		{unix.IFF_PROMISC, "PROMISC"},
		{unix.IFF_MULTICAST, "MULTICAST"},
		{unix.IFF_LOWER_UP, "LOWER_UP"},
	}
	out := make([]string, 0, len(all))
	for _, f := range all {
		if a.RawFlags&f.bit != 0 {
			out = append(out, f.name)
		}
	}
	return out
}

func (n *Netlink) Routes(ctx context.Context) ([]Route, error) {
	routes, err := netlink.RouteList(nil, netlink.FAMILY_ALL)
	if err != nil {
		return nil, i18n.Errorf(ctx, "listing routes: %w", err)
	}
	names := map[int]string{}
	if links, err := netlink.LinkList(); err == nil {
		for _, l := range links {
			names[l.Attrs().Index] = l.Attrs().Name
		}
	}

	out := make([]Route, 0, len(routes))
	for _, r := range routes {
		converted := Route{
			Device:   names[r.LinkIndex],
			Metric:   r.Priority,
			Table:    strconv.Itoa(r.Table),
			Protocol: r.Protocol.String(),
		}
		if r.Dst == nil {
			converted.Destination = "default"
			converted.IsDefault = true
		} else {
			converted.Destination = r.Dst.String()
			ones, _ := r.Dst.Mask.Size()
			converted.IsDefault = ones == 0
		}
		if r.Gw != nil {
			converted.Gateway = ipString(r.Gw)
		}
		if r.Src != nil {
			converted.Source = ipString(r.Src)
		}
		out = append(out, converted)
	}
	return out, nil
}

func (n *Netlink) Statistics(ctx context.Context, name string) (Statistics, error) {
	l, err := n.byName(ctx, name)
	if err != nil {
		return Statistics{}, err
	}
	a := l.Attrs()
	if a.Statistics == nil {
		return Statistics{}, nil
	}
	return Statistics{
		RxBytes: a.Statistics.RxBytes, TxBytes: a.Statistics.TxBytes,
		RxPackets: a.Statistics.RxPackets, TxPackets: a.Statistics.TxPackets,
		RxErrors: a.Statistics.RxErrors, TxErrors: a.Statistics.TxErrors,
		RxDropped: a.Statistics.RxDropped, TxDropped: a.Statistics.TxDropped,
	}, nil
}

// Subscribe streams link notifications. Detecting an interface appearing or
// vanishing this way is what keeps the monitor supervisor event-driven rather
// than polling (§8.1, §10.3).
func (n *Netlink) Subscribe(ctx context.Context) (<-chan Event, error) {
	updates := make(chan netlink.LinkUpdate, 64)
	done := make(chan struct{})

	if err := netlink.LinkSubscribeWithOptions(updates, done, netlink.LinkSubscribeOptions{
		// A dropped notification would silently desynchronise the panel from the
		// kernel, so the error is surfaced rather than swallowed.
		ErrorCallback: func(err error) {
			trace(context.Background(), "LinkSubscribe", err)
		},
	}); err != nil {
		close(done)
		return nil, fmt.Errorf("subscribing to link events: %w", err)
	}

	out := make(chan Event, 64)
	go func() {
		defer close(out)
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				return
			case update, ok := <-updates:
				if !ok {
					return
				}
				ev := Event{Kind: EventChanged, Link: convertLink(update.Link)}
				switch update.Header.Type {
				case unix.RTM_NEWLINK:
					ev.Kind = EventAdded
				case unix.RTM_DELLINK:
					ev.Kind = EventRemoved
				}
				select {
				case out <- ev:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return out, nil
}

// trace appends a netlink call to the operation trace on the context.
func trace(ctx context.Context, detail string, err error) {
	op := audit.Operation{Kind: audit.KindNetlink, Detail: detail}
	if err != nil {
		op.Error = err.Error()
	}
	audit.TraceFrom(ctx).Add(op)
}
