package validate

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/sageparadax/Tunnel-Panel/internal/i18n"
	"github.com/sageparadax/Tunnel-Panel/internal/link"
	"github.com/sageparadax/Tunnel-Panel/internal/model"
	"github.com/sageparadax/Tunnel-Panel/internal/settings"
)

// Numeric bounds of §7.3.
const (
	MaxTtl    = 255
	MaxGreKey = 4294967295
	// ERSPAN carries a GRE key but its header reserves only ten bits for it.
	MaxErspanKey    = 1023
	MaxFwMark       = 4294967295
	MaxTunnelNumber = 65535
	MaxQueueLength  = 1000000
	// ERSPAN v1 carries a 20-bit session index whose accepted range starts at
	// zero: erspan_netlink_parms and config_parse_erspan_index both take
	// 0..0xFFFFF, with 0 as the default. v2 carries a hardware identifier
	// whose documented range is six bits.
	MinErspanIndex      = 0
	MaxErspanIndex      = 1048575
	MaxErspanHardwareID = 63
)

var tosRe = regexp.MustCompile(`^(inherit|0x[0-9a-fA-F]{1,2}|[0-9]{1,3})$`)

// inheritNumberRe accepts the vocabulary of the IPv6 outer-header fields that
// iproute2 takes as a bare word: "inherit", a decimal number, or a 0x
// hexadecimal number. Anchoring it to the whole value is what refuses a space
// that would split the argv and a newline that would start a new systemd
// directive when the same argv is rendered into a unit file.
var inheritNumberRe = regexp.MustCompile(`^(inherit|[0-9]+|0[xX][0-9a-fA-F]+)$`)

// etherTypeRe accepts the hexadecimal ethertype iproute2 expects, such as
// 0x88be or 0x0800.
var etherTypeRe = regexp.MustCompile(`^0[xX][0-9a-fA-F]{1,4}$`)

// Validator checks a tunnel request against the rules of §7.
//
// It owns no state of its own: kernel state comes from the link manager and
// stored state from the repository, both collected once per pass so that every
// rule sees the same snapshot.
type Validator struct {
	Links    link.LinkManager
	Repo     Repository
	Settings Settings
	// AdoptPath is the API path of the adoption endpoint, quoted in an
	// ADOPTABLE answer so the frontend can offer the action directly (§7.5).
	AdoptPath string
}

// New returns a validator.
func New(links link.LinkManager, repo Repository, set Settings, adoptPath string) *Validator {
	return &Validator{Links: links, Repo: repo, Settings: set, AdoptPath: adoptPath}
}

// ValidateStatic applies every rule that needs no live state: the syntax of the
// interface name, the endpoints, the numeric fields, and the addresses.
//
// This is the phase that fixes the legacy script's worst bug. Given
// LocalEndpoint = "not-an-ip" it fails here, before the kernel or the database
// has been consulted at all, so no code path exists along which a malformed
// endpoint could reach a systemd unit.
//
// With no request to take a language from, its messages are said in the
// panel's own; ValidateStaticContext says them in the request's.
func ValidateStatic(in TunnelInput) *Errors { return validateStatic(context.Background(), in, false) }

// ValidateStaticContext is ValidateStatic with its messages said in the
// language ctx carries.
func ValidateStaticContext(ctx context.Context, in TunnelInput) *Errors {
	return validateStatic(ctx, in, false)
}

// ValidateSupplied applies the same static rules to the fields a request
// actually carries, skipping the ones the panel is about to fill in from the
// settings. It exists so that a malformed endpoint is rejected before anything
// at all happens — including the kernel read that allocating a subnet needs.
// The full static pass runs again once the defaults are in place.
//
// Like ValidateStatic it speaks the panel's language; ValidateSuppliedContext
// speaks the request's.
func ValidateSupplied(in TunnelInput) *Errors { return validateStatic(context.Background(), in, true) }

// ValidateSuppliedContext is ValidateSupplied with its messages said in the
// language ctx carries.
func ValidateSuppliedContext(ctx context.Context, in TunnelInput) *Errors {
	return validateStatic(ctx, in, true)
}

func validateStatic(ctx context.Context, in TunnelInput, partial bool) *Errors {
	errs := &Errors{}

	validateType(ctx, in, errs, partial)
	if !partial || strings.TrimSpace(in.InterfaceName) != "" {
		validateName(ctx, in, errs)
	}
	validateBindDevice(ctx, in, errs)
	validateEndpoints(ctx, in, errs, partial)
	validateNumbers(ctx, in, errs, partial)
	validateAddressSyntax(ctx, in, errs)

	return errs
}

// validateType checks the three lookup references. When partial is set, a zero
// identifier means "the panel will fill this in" rather than "invalid".
func validateType(ctx context.Context, in TunnelInput, errs *Errors, partial bool) {
	unset := func(id int64) bool { return partial && id == 0 }

	if !unset(in.TunnelTypeID) && model.TunnelTypeKind(in.TunnelTypeID) == "" {
		errs.Add("tunnel_type_id", CodeInvalidType,
			i18n.T(ctx, "%d is not a known tunnel type", in.TunnelTypeID), nil)
	}
	if !unset(in.TunnelSideID) && model.SideSlot(in.TunnelSideID) == "" {
		errs.Add("tunnel_side_id", CodeInvalidSide,
			i18n.T(ctx, "%d is not a known side; a tunnel has exactly two ends, A and B", in.TunnelSideID), nil)
	}
	if !unset(in.PersistenceTypeID) {
		switch in.PersistenceTypeID {
		case model.PersistenceTypeSystemd, model.PersistenceTypeNetworkd, model.PersistenceTypeRuntime:
		default:
			errs.Add("persistence_type_id", CodeInvalidPersistence,
				i18n.T(ctx, "%d is not a known persistence type", in.PersistenceTypeID), nil)
		}
	}
}

func validateName(ctx context.Context, in TunnelInput, errs *Errors) {
	if message := InterfaceNameMessage(ctx, in.InterfaceName); message != "" {
		errs.Add("interface_name", CodeInvalidName, message, nil)
		return
	}
	if IsReservedInterfaceName(in.InterfaceName) {
		errs.Add("interface_name", CodeNameReserved,
			i18n.T(ctx, "%q is a device the kernel creates for itself and cannot be used for a tunnel.",
				in.InterfaceName),
			map[string]any{"reserved": ReservedInterfaceNames})
	}
}

// validateBindDevice checks the optional underlay interface against the same
// syntactic rules as a tunnel name. It is written into `dev <name>` in the ip
// argv and into the persisted unit file, so a space, a slash or a name longer
// than IFNAMSIZ is refused here rather than by the kernel after the fact.
func validateBindDevice(ctx context.Context, in TunnelInput, errs *Errors) {
	if strings.TrimSpace(in.BindDevice) == "" {
		return
	}
	if message := InterfaceNameMessage(ctx, in.BindDevice); message != "" {
		errs.Add("bind_device", CodeInvalidName, message, nil)
	}
}

// validateEndpoints applies §7.2. Every address is parsed with net/netip and
// anything unparseable is rejected outright.
func validateEndpoints(ctx context.Context, in TunnelInput, errs *Errors, partial bool) {
	wantIPv6 := in.IsIPv6()
	// With no tunnel type chosen yet there is nothing to match the family
	// against; the full pass checks it once the default is in place.
	checkFamily := !partial || in.TunnelTypeID != 0

	local, localOK := parseEndpoint(ctx, in.LocalEndpoint, "local_endpoint", false, wantIPv6, checkFamily, in.BindDevice, errs)
	remote, remoteOK := parseEndpoint(ctx, in.RemoteEndpoint, "remote_endpoint", true, wantIPv6, checkFamily, in.BindDevice, errs)

	if localOK && remoteOK && local == remote {
		errs.Add("remote_endpoint", CodeEndpointsIdentical,
			i18n.T(ctx, "The local and remote endpoints are the same address. A tunnel connects two "+
				"different hosts."), nil)
	}
}

// bySide picks the sentence about the endpoint being checked. Each endpoint has
// a sentence of its own rather than one sentence with "local" or "remote"
// dropped into it, because the word does not sit in the same place in every
// language.
func bySide(remote bool, local, remoteSentence string) string {
	if remote {
		return remoteSentence
	}
	return local
}

// parseEndpoint parses and rejects one endpoint per §7.2.
func parseEndpoint(ctx context.Context, value, field string, remote, wantIPv6, checkFamily bool, bindDevice string, errs *Errors) (netip.Addr, bool) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		errs.Add(field, CodeInvalidEndpoint, bySide(remote,
			i18n.T(ctx, "The local endpoint is required."),
			i18n.T(ctx, "The remote endpoint is required.")), nil)
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		errs.Add(field, CodeInvalidEndpoint,
			i18n.T(ctx, "%q is not an IP address.", value),
			map[string]any{"value": value})
		return netip.Addr{}, false
	}
	addr = addr.Unmap()

	switch {
	case addr.IsUnspecified():
		errs.Add(field, CodeInvalidEndpoint, bySide(remote,
			i18n.T(ctx, "The local endpoint may not be the unspecified address %s.", addr),
			i18n.T(ctx, "The remote endpoint may not be the unspecified address %s.", addr)), nil)
		return addr, false
	case addr.IsLoopback():
		errs.Add(field, CodeInvalidEndpoint, bySide(remote,
			i18n.T(ctx, "The local endpoint may not be a loopback address."),
			i18n.T(ctx, "The remote endpoint may not be a loopback address.")), nil)
		return addr, false
	case addr.IsMulticast():
		errs.Add(field, CodeInvalidEndpoint, bySide(remote,
			i18n.T(ctx, "The local endpoint may not be a multicast address."),
			i18n.T(ctx, "The remote endpoint may not be a multicast address.")), nil)
		return addr, false
	case IsReservedAddress(addr):
		errs.Add(field, CodeInvalidEndpoint, bySide(remote,
			i18n.T(ctx, "The local endpoint %s is in a reserved range and cannot carry a tunnel.", addr),
			i18n.T(ctx, "The remote endpoint %s is in a reserved range and cannot carry a tunnel.", addr)), nil)
		return addr, false
	case addr.IsLinkLocalUnicast() && strings.TrimSpace(bindDevice) == "":
		// A link-local address is only meaningful together with the interface it
		// is scoped to, so it is accepted only when a bind device is given.
		errs.Add(field, CodeInvalidEndpoint, bySide(remote,
			i18n.T(ctx, "The local endpoint %s is link-local, which is only usable when a bind device "+
				"is set.", addr),
			i18n.T(ctx, "The remote endpoint %s is link-local, which is only usable when a bind device "+
				"is set.", addr)), nil)
		return addr, false
	}

	if !checkFamily {
		return addr, true
	}
	if wantIPv6 && addr.Is4() {
		errs.Add(field, CodeEndpointFamily, bySide(remote,
			i18n.T(ctx, "The local endpoint %s is IPv4, but this tunnel type carries its underlay over "+
				"IPv6.", addr),
			i18n.T(ctx, "The remote endpoint %s is IPv4, but this tunnel type carries its underlay over "+
				"IPv6.", addr)), nil)
		return addr, false
	}
	if !wantIPv6 && addr.Is6() {
		errs.Add(field, CodeEndpointFamily, bySide(remote,
			i18n.T(ctx, "The local endpoint %s is IPv6, but this tunnel type carries its underlay over "+
				"IPv4.", addr),
			i18n.T(ctx, "The remote endpoint %s is IPv6, but this tunnel type carries its underlay over "+
				"IPv4.", addr)), nil)
		return addr, false
	}
	return addr, true
}

func validateNumbers(ctx context.Context, in TunnelInput, errs *Errors, partial bool) {
	// A zero MTU or TTL in a partial request means the request did not state one,
	// so the setting supplies it; the full pass checks the resulting value.
	if (!partial || in.Mtu != 0) && (in.Mtu < MinMtu || in.Mtu > MaxMtu) {
		errs.Add("mtu", CodeInvalidMtu, i18n.T(ctx, "The MTU must be between %d and %d.", MinMtu, MaxMtu), nil)
	}
	if in.Ttl < 0 || in.Ttl > MaxTtl {
		errs.Add("ttl", CodeInvalidTtl,
			i18n.T(ctx, "The TTL must be between 0 and %d, where 0 means inherit.", MaxTtl), nil)
	}
	if in.HopLimit != nil && (*in.HopLimit < 0 || *in.HopLimit > MaxTtl) {
		errs.Add("hop_limit", CodeInvalidTtl,
			i18n.T(ctx, "The hop limit must be between 0 and %d, where 0 means inherit.", MaxTtl), nil)
	}
	if in.Tos != "" && !tosRe.MatchString(in.Tos) {
		errs.Add("tos", CodeInvalidTos,
			i18n.T(ctx, `The type of service must be "inherit" or a value such as 0x10 or 16.`), nil)
	}
	// The IPv6 outer-header fields are written into the ip argv and then into a
	// root-owned unit file, so their whole accepted vocabulary is checked here:
	// a space would split the command and a newline would add a directive.
	if in.TrafficClass != "" && !inheritNumberRe.MatchString(in.TrafficClass) {
		errs.Add("traffic_class", CodeInvalidTrafficClass,
			i18n.T(ctx, `The traffic class must be "inherit", a number, or a hexadecimal value such `+
				`as 0x10, with no spaces or control characters.`), nil)
	}
	if in.FlowLabel != "" && !inheritNumberRe.MatchString(in.FlowLabel) {
		errs.Add("flow_label", CodeInvalidFlowLabel,
			i18n.T(ctx, `The flow label must be "inherit", a number, or a hexadecimal value such `+
				`as 0x1f, with no spaces or control characters.`), nil)
	}
	if in.IsERSPAN() {
		if in.IKey != nil && (*in.IKey < 0 || *in.IKey > MaxErspanKey) {
			errs.Add("ikey", CodeInvalidKey,
				i18n.T(ctx, "An ERSPAN key must be between 0 and %d.", int64(MaxErspanKey)), nil)
		}
		if in.OKey != nil && (*in.OKey < 0 || *in.OKey > MaxErspanKey) {
			errs.Add("okey", CodeInvalidKey,
				i18n.T(ctx, "An ERSPAN key must be between 0 and %d.", int64(MaxErspanKey)), nil)
		}
	} else {
		if in.IKey != nil && (*in.IKey < 0 || *in.IKey > MaxGreKey) {
			errs.Add("ikey", CodeInvalidKey, i18n.T(ctx, "A GRE key must be between 0 and %d.", int64(MaxGreKey)), nil)
		}
		if in.OKey != nil && (*in.OKey < 0 || *in.OKey > MaxGreKey) {
			errs.Add("okey", CodeInvalidKey, i18n.T(ctx, "A GRE key must be between 0 and %d.", int64(MaxGreKey)), nil)
		}
	}
	if in.FwMark != nil && (*in.FwMark < 0 || *in.FwMark > MaxFwMark) {
		errs.Add("fwmark", CodeInvalidFwMark,
			i18n.T(ctx, "A firewall mark must be between 0 and %d.", int64(MaxFwMark)), nil)
	}
	if in.TxQueueLength != nil && (*in.TxQueueLength < 0 || *in.TxQueueLength > MaxQueueLength) {
		errs.Add("tx_queue_length", CodeInvalidQueueLength,
			i18n.T(ctx, "The transmit queue length must be between 0 and %d.", MaxQueueLength), nil)
	}
	// The legacy script welded the tunnel number to the third octet and so could
	// not exceed 255. That limit belongs to an addressing scheme, not to tunnels,
	// so the general rule is the full 16-bit range; a pool that cannot hold the
	// number rejects it separately, against the pool (§7.3).
	if in.TunnelNumber != nil && (*in.TunnelNumber < 0 || *in.TunnelNumber > MaxTunnelNumber) {
		errs.Add("tunnel_number", CodeInvalidNumber,
			i18n.T(ctx, "The tunnel number must be between 0 and %d.", MaxTunnelNumber), nil)
	}
	if in.EncapLimit != nil && (*in.EncapLimit < 0 || *in.EncapLimit > 255) {
		errs.Add("encap_limit", CodeInvalidNumber,
			i18n.T(ctx, "The encapsulation limit must be between 0 and 255."), nil)
	}
	validateErspan(ctx, in, errs)
	validateBareUDP(ctx, in, errs)
	validateMonitorOverrides(ctx, in, errs)
	validateDfConflict(ctx, in, errs)
}

// CodeDfPairConflict refuses the one flag pair the kernel itself refuses. It
// joins the machine-readable codes of errors.go as part of the same stable
// API contract.
const CodeDfPairConflict = "PMTUD_IGNORE_DF_CONFLICT"

// validateDfConflict refuses a tunnel that both discovers the path MTU and
// ignores the DF bit. With path MTU discovery enabled the kernel sets IP_DF on
// every packet, so ipgre_netlink_parms answers -EINVAL when ignore_df is also
// set, and systemd's netdev_tunnel_verify drops the netdev over the same pair.
// It is checked only for the kinds whose argv or netdev the panel writes both
// flags to: the GRE variants and ERSPAN. IPIP, SIT and BareUDP never carry
// ignore-df at all, so there the flags are inert and stay accepted.
func validateDfConflict(ctx context.Context, in TunnelInput, errs *Errors) {
	if !in.IsPathMtuDiscovery || !in.IsIgnoreDf {
		return
	}
	kind := in.Kind()
	if !link.IsGREFamilyKind(kind) && !link.IsERSPANKind(kind) {
		return
	}
	errs.Add("is_ignore_df", CodeDfPairConflict,
		i18n.T(ctx, "Path MTU discovery and ignore-df cannot both be enabled: with path MTU discovery "+
			"on, the kernel sets the DF bit on every packet and refuses a tunnel that also ignores it."), nil)
}

// validateErspan checks the ERSPAN-only fields. Each is optional on its own, but
// when present must fall in its accepted range or vocabulary. The index and the
// hardware identifier belong to different versions, so their bounds are applied
// only to the version that carries them: v1 has a 20-bit index in 0..0xFFFFF,
// v2 has a hardware identifier in 0..63. A field of the other version is
// ignored by both iproute2 and networkd, so it is not rejected here either.
func validateErspan(ctx context.Context, in TunnelInput, errs *Errors) {
	version := 1
	if in.ErspanVersion != nil {
		version = int(*in.ErspanVersion)
		if version < 1 || version > 2 {
			errs.Add("erspan_version", CodeInvalidErspan,
				i18n.T(ctx, "The ERSPAN version must be 1 or 2."), nil)
		}
	}
	switch version {
	case 2:
		if in.ErspanHardwareID != nil &&
			(*in.ErspanHardwareID < 0 || *in.ErspanHardwareID > MaxErspanHardwareID) {
			errs.Add("erspan_hardware_id", CodeInvalidErspan,
				i18n.T(ctx, "The ERSPAN hardware identifier must be between 0 and %d.",
					int64(MaxErspanHardwareID)), nil)
		}
	default:
		if in.ErspanIndex != nil &&
			(*in.ErspanIndex < MinErspanIndex || *in.ErspanIndex > MaxErspanIndex) {
			errs.Add("erspan_index", CodeInvalidErspan,
				i18n.T(ctx, "The ERSPAN index must be between %d and %d.",
					int64(MinErspanIndex), int64(MaxErspanIndex)), nil)
		}
	}
	switch strings.ToLower(strings.TrimSpace(in.ErspanDirection)) {
	case "", "ingress", "egress":
	default:
		errs.Add("erspan_direction", CodeInvalidErspan,
			i18n.T(ctx, "The ERSPAN direction must be \"ingress\" or \"egress\"."), nil)
	}
}

// validateBareUDP checks the BareUDP-only fields. iproute2 requires both a
// destination port and an ethertype, so a BareUDP request without them cannot
// produce a working interface and is refused here rather than at apply time.
func validateBareUDP(ctx context.Context, in TunnelInput, errs *Errors) {
	if in.IsBareUDP() {
		if in.BareUDPPort == nil {
			errs.Add("bareudp_port", CodeInvalidBareUDP,
				i18n.T(ctx, "A BareUDP tunnel needs a destination port between 1 and 65535."), nil)
		}
		if strings.TrimSpace(in.BareUDPEtherType) == "" {
			errs.Add("bareudp_ethertype", CodeInvalidBareUDP,
				i18n.T(ctx, "A BareUDP tunnel needs an ethertype such as 0x88be."), nil)
		}
	}
	if in.BareUDPPort != nil && (*in.BareUDPPort < 1 || *in.BareUDPPort > 65535) {
		errs.Add("bareudp_port", CodeInvalidBareUDP,
			i18n.T(ctx, "The BareUDP port must be between 1 and 65535."), nil)
	}
	if in.BareUDPSrcPort != nil && (*in.BareUDPSrcPort < 0 || *in.BareUDPSrcPort > 65535) {
		errs.Add("bareudp_src_port", CodeInvalidBareUDP,
			i18n.T(ctx, "The BareUDP source port must be between 0 and 65535."), nil)
	}
	if ether := strings.TrimSpace(in.BareUDPEtherType); ether != "" && !etherTypeRe.MatchString(ether) {
		errs.Add("bareudp_ethertype", CodeInvalidBareUDP,
			i18n.T(ctx, "The BareUDP ethertype must be a hexadecimal value such as 0x88be."), nil)
	}
}

// validateMonitorOverrides holds a per-tunnel override to the same bounds as
// the global it overrides.
//
// The bounds are read from the settings schema rather than repeated here. That
// is the whole point: a tunnel must not accept a probe interval the settings
// page would refuse, and the two must not be able to drift apart when one of
// them is changed. A field the schema does not describe is left alone rather
// than guessed at.
func validateMonitorOverrides(ctx context.Context, in TunnelInput, errs *Errors) {
	validateSettingOverrides(ctx, in.MonitorOverrides(), CodeInvalidMonitorOverride, errs)
}

func validateSettingOverrides(ctx context.Context, overrides []MonitorOverride, code string, errs *Errors) {
	for _, o := range overrides {
		if o.Value == nil {
			continue // null means inherit, which is always allowed
		}
		def, ok := settings.Lookup(o.SettingKey)
		if !ok {
			continue
		}
		value := *o.Value
		if o.Whole && value != math.Trunc(value) {
			errs.Add(o.Field, code, i18n.T(ctx, "This must be a whole number."), nil)
			continue
		}
		min, max := def.Constraints.Min, def.Constraints.Max
		if (min != nil && value < *min) || (max != nil && value > *max) {
			errs.Add(o.Field, code, overrideRange(ctx, min, max), nil)
		}
	}
}

// overrideRange says the range an override has to fall in. A setting bounded
// on one side only has a sentence of its own rather than "between 1 and no
// maximum".
func overrideRange(ctx context.Context, min, max *float64) string {
	switch {
	case min != nil && max != nil:
		return i18n.T(ctx, "This must be between %s and %s, the same range as the global setting it "+
			"overrides, or empty to inherit it.", formatBound(*min), formatBound(*max))
	case min != nil:
		return i18n.T(ctx, "This must be at least %s, the same as the global setting it overrides, or "+
			"empty to inherit it.", formatBound(*min))
	default:
		return i18n.T(ctx, "This must be at most %s, the same as the global setting it overrides, or "+
			"empty to inherit it.", formatBound(*max))
	}
}

// formatBound prints a bound the way the settings page does: as a whole number
// when it is one, so an operator is not told the minimum is "0.2000000".
func formatBound(v float64) string {
	return strconv.FormatFloat(v, 'g', -1, 64)
}

// validateAddressSyntax applies the parsing half of §7.4.
func validateAddressSyntax(ctx context.Context, in TunnelInput, errs *Errors) {
	seen := map[string]bool{}
	for i, addr := range in.Addresses {
		field := fmt.Sprintf("addresses.%d.address", i)
		prefix, err := ParsePrefix(addr.Address, addr.PrefixLength)
		if err != nil {
			errs.Add(field, CodeInvalidAddress, prefixMessage(ctx, addr.Address, addr.PrefixLength), nil)
			continue
		}
		if prefix.Addr().IsMulticast() {
			errs.Add(field, CodeInvalidAddress,
				i18n.T(ctx, "A tunnel address may not be a multicast address."), nil)
			continue
		}
		// /31 is explicitly permitted for IPv4 point-to-point links (RFC 3021),
		// which is exactly what a tunnel is; /32 needs an explicit peer.
		if prefix.Addr().Is4() && prefix.Bits() == 32 && strings.TrimSpace(addr.PeerAddress) == "" {
			errs.Add(fmt.Sprintf("addresses.%d.prefix_length", i), CodeInvalidPrefixLen,
				i18n.T(ctx, "A /32 address needs an explicit peer address, or use /31 for a two-address "+
					"point-to-point link or /30 for the classic four-address form."), nil)
		}
		if addr.PeerAddress != "" {
			peer, err := netip.ParseAddr(strings.TrimSpace(addr.PeerAddress))
			if err != nil {
				errs.Add(fmt.Sprintf("addresses.%d.peer_address", i), CodeInvalidAddress,
					i18n.T(ctx, "%q is not an IP address.", addr.PeerAddress), nil)
			} else if peer.Unmap().Is4() != prefix.Addr().Is4() {
				errs.Add(fmt.Sprintf("addresses.%d.peer_address", i), CodeInvalidAddress,
					i18n.T(ctx, "The peer address is not in the same address family as the address."), nil)
			}
		}

		key := prefix.String()
		if seen[key] {
			errs.Add(field, CodeAddressConflict,
				i18n.T(ctx, "%s is listed more than once on this tunnel.", key), nil)
		}
		seen[key] = true
	}
}

// CollectState gathers the live picture every stateful rule checks against.
func (v *Validator) CollectState(ctx context.Context) (State, error) {
	var st State
	links, err := v.Links.List(ctx)
	if err != nil {
		return st, i18n.Errorf(ctx, "reading interfaces: %w", err)
	}
	st.Links = links

	routes, err := v.Links.Routes(ctx)
	if err != nil {
		// A host with no routing table readable is unusual but not a reason to
		// refuse validation; the overlap rule simply has nothing to check.
		routes = nil
	}
	st.Routes = routes

	if v.Repo != nil {
		tunnels, err := v.Repo.ExistingTunnels(ctx)
		if err != nil {
			return st, i18n.Errorf(ctx, "reading stored tunnels: %w", err)
		}
		st.Tunnels = tunnels
	}
	return st, nil
}

// Validate runs both phases. Static rules run first and short-circuit: nothing
// is read from the kernel or the database until the input itself is sound.
func (v *Validator) Validate(ctx context.Context, in TunnelInput) (Result, error) {
	if errs := validateStatic(ctx, in, false); !errs.Empty() {
		return Result{}, errs
	}
	st, err := v.CollectState(ctx)
	if err != nil {
		return Result{}, err
	}
	return v.ValidateAgainst(ctx, in, st)
}

// ValidateAgainst applies the rules that need live state: name and endpoint
// collisions, address conflicts, route overlap, public ranges, and the MTU
// advisory (§7.1, §7.4, §7.5, §7.6).
func (v *Validator) ValidateAgainst(ctx context.Context, in TunnelInput, st State) (Result, error) {
	var result Result
	errs := &Errors{}

	if err := v.checkNameCollision(ctx, in, st, errs); err != nil {
		return result, err
	}
	v.checkEndpointConflicts(ctx, in, st, errs, &result)
	v.checkAddressConflicts(ctx, in, st, errs, &result)
	v.checkLocalEndpointPresent(ctx, in, st, errs, &result)
	v.checkPool(ctx, in, errs)

	if !errs.Empty() {
		return result, errs
	}

	result.Mtu = v.adviseMtu(ctx, in, st)
	if w, ok := result.Mtu.warning(ctx); ok {
		result.AddWarning(w)
	}
	v.addKeyWarnings(ctx, in, &result)
	if in.PersistenceTypeID == model.PersistenceTypeRuntime {
		result.AddWarning(Warning{
			Code:  WarnRuntimeOnly,
			Field: "persistence_type_id",
			Message: i18n.T(ctx, "This tunnel is configured in the running kernel only. It will not exist "+
				"after a reboot. Choose systemd or networkd persistence if it should come back."),
		})
	}
	return result, nil
}

// checkNameCollision applies the live half of §7.1 and the adoption rule of
// §7.5. A tunnel that already exists and matches the request is not a conflict
// to be renamed around; it is a candidate for adoption.
func (v *Validator) checkNameCollision(ctx context.Context, in TunnelInput, st State, errs *Errors) error {
	for _, existing := range st.Tunnels {
		if existing.TunnelID == in.TunnelID {
			continue
		}
		if existing.InterfaceName == in.InterfaceName {
			errs.Add("interface_name", CodeNameConflict,
				i18n.T(ctx, "A tunnel named %q already exists in the panel.", in.InterfaceName),
				map[string]any{"tunnel_id": existing.TunnelID})
			return nil
		}
	}

	observed, exists := st.LinkByName(in.InterfaceName)
	if !exists {
		return nil
	}
	// Updating a tunnel that already exists under its own name is normal.
	if in.TunnelID != 0 && v.tunnelOwnsName(in.TunnelID, in.InterfaceName, st) {
		return nil
	}

	if observed.IsTunnel() {
		return &AdoptableError{
			InterfaceName: in.InterfaceName,
			Reason: i18n.T(ctx, "An interface of this name already exists on this system and is a tunnel, "+
				"but the panel has no record of it. Adopt it to import its parameters instead of creating "+
				"a second one."),
			AdoptPath: v.AdoptPath,
			Observed:  observedSummary(observed),
		}
	}
	errs.Add("interface_name", CodeNameConflict,
		i18n.T(ctx, "The interface %q already exists on this system and is not a tunnel.", in.InterfaceName),
		map[string]any{"kind": observed.Kind, "index": observed.Index})
	return nil
}

func (v *Validator) tunnelOwnsName(id int64, name string, st State) bool {
	for _, existing := range st.Tunnels {
		if existing.TunnelID == id {
			return existing.InterfaceName == name
		}
	}
	return false
}

func observedSummary(l link.Link) map[string]any {
	out := map[string]any{
		"interface_name": l.Name,
		"kind":           l.Kind,
		"mtu":            l.MTU,
		"oper_state":     l.OperState,
		"is_up":          l.IsUp,
	}
	if l.Tunnel != nil {
		out["local_endpoint"] = l.Tunnel.Local
		out["remote_endpoint"] = l.Tunnel.Remote
		out["ttl"] = l.Tunnel.Ttl
		if l.Tunnel.IKey != nil {
			out["ikey"] = *l.Tunnel.IKey
		}
		if l.Tunnel.OKey != nil {
			out["okey"] = *l.Tunnel.OKey
		}
	}
	addresses := make([]string, 0, len(l.Addresses))
	for _, a := range l.Addresses {
		addresses = append(addresses, a.String())
	}
	out["addresses"] = addresses
	return out
}

// checkEndpointConflicts applies §7.5: the tuple that actually collides at the
// kernel level is (local, remote, ikey, okey), and it collides in either
// direction.
func (v *Validator) checkEndpointConflicts(ctx context.Context, in TunnelInput, st State, errs *Errors, result *Result) {
	// BareUDP has no endpoints and no GRE key. The kernel identifies it by its
	// destination port, so that is the only tuple that can collide.
	if in.IsBareUDP() {
		v.checkBareUDPPortConflicts(ctx, in, st, errs)
		return
	}
	for _, existing := range st.Tunnels {
		if existing.TunnelID == in.TunnelID {
			continue
		}
		if !sameEndpointPair(in, existing) || !sameKeys(in.IKey, in.OKey, existing.IKey, existing.OKey) {
			continue
		}
		errs.Add("remote_endpoint", CodeEndpointConflict,
			i18n.T(ctx, "The tunnel %q already uses this combination of endpoints and keys. "+
				"The kernel identifies a GRE tunnel by exactly that, so a second one would collide.",
				existing.InterfaceName),
			map[string]any{"tunnel_id": existing.TunnelID, "interface_name": existing.InterfaceName})
		return
	}

	// The same check against live state, which catches a tunnel created outside
	// the panel.
	for _, l := range st.Links {
		if !l.IsTunnel() || l.Tunnel == nil || l.Name == in.InterfaceName {
			continue
		}
		if !sameEndpointStrings(in.LocalEndpoint, in.RemoteEndpoint, l.Tunnel.Local, l.Tunnel.Remote) {
			continue
		}
		if !sameKeys(in.IKey, in.OKey, keyPtr(l.Tunnel.IKey), keyPtr(l.Tunnel.OKey)) {
			continue
		}
		errs.Add("remote_endpoint", CodeEndpointConflict,
			i18n.T(ctx, "The interface %q on this system already uses this combination of endpoints "+
				"and keys, though the panel does not manage it. Adopt it or change the key.", l.Name),
			map[string]any{"interface_name": l.Name, "adopt_path": v.AdoptPath})
		return
	}
}

// checkBareUDPPortConflicts applies §7.5 to BareUDP, whose only identity at the
// kernel level is the destination port.
func (v *Validator) checkBareUDPPortConflicts(ctx context.Context, in TunnelInput, st State, errs *Errors) {
	if in.BareUDPPort == nil {
		return
	}
	for _, existing := range st.Tunnels {
		if existing.TunnelID == in.TunnelID {
			continue
		}
		if existing.TunnelTypeID != model.TunnelTypeBareUDP || !samePort(in.BareUDPPort, existing.BareUDPPort) {
			continue
		}
		errs.Add("bareudp_port", CodeEndpointConflict,
			i18n.T(ctx, "The BareUDP port %d is already used by the tunnel %q.",
				*in.BareUDPPort, existing.InterfaceName),
			map[string]any{"tunnel_id": existing.TunnelID, "interface_name": existing.InterfaceName})
		return
	}

	// The same check against live state, which catches a tunnel created outside
	// the panel.
	for _, l := range st.Links {
		if !link.IsBareUDPKind(l.Kind) || l.Tunnel == nil || l.Name == in.InterfaceName {
			continue
		}
		if l.Tunnel.BareUDPPort == nil || *l.Tunnel.BareUDPPort != int(*in.BareUDPPort) {
			continue
		}
		errs.Add("bareudp_port", CodeEndpointConflict,
			i18n.T(ctx, "The BareUDP port %d is already used by the interface %q on this system, "+
				"though the panel does not manage it.", *in.BareUDPPort, l.Name),
			map[string]any{"interface_name": l.Name, "adopt_path": v.AdoptPath})
		return
	}
}

func samePort(a, b *int64) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func keyPtr(v *uint32) *int64 {
	if v == nil {
		return nil
	}
	n := int64(*v)
	return &n
}

func sameEndpointPair(in TunnelInput, existing ExistingTunnel) bool {
	return sameEndpointStrings(in.LocalEndpoint, in.RemoteEndpoint, existing.LocalEndpoint, existing.RemoteEndpoint)
}

// sameEndpointStrings compares an endpoint pair in either direction, since a
// tunnel with the endpoints swapped is the same kernel-level tuple.
func sameEndpointStrings(localA, remoteA, localB, remoteB string) bool {
	a1, err1 := netip.ParseAddr(strings.TrimSpace(localA))
	a2, err2 := netip.ParseAddr(strings.TrimSpace(remoteA))
	b1, err3 := netip.ParseAddr(strings.TrimSpace(localB))
	b2, err4 := netip.ParseAddr(strings.TrimSpace(remoteB))
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
		return false
	}
	a1, a2, b1, b2 = a1.Unmap(), a2.Unmap(), b1.Unmap(), b2.Unmap()
	return (a1 == b1 && a2 == b2) || (a1 == b2 && a2 == b1)
}

func sameKeys(ia, oa, ib, ob *int64) bool {
	return sameKey(ia, ib) && sameKey(oa, ob)
}

func sameKey(a, b *int64) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// checkAddressConflicts applies the live half of §7.4: an address already on
// another interface, a subnet overlapping an existing route, and a globally
// routable range.
func (v *Validator) checkAddressConflicts(ctx context.Context, in TunnelInput, st State, errs *Errors, result *Result) {
	allowPublic := v.settingBool("addressing.allow_public_ranges", false)
	checkOverlap := v.settingBool("addressing.check_route_overlap", true)

	for i, addr := range in.Addresses {
		field := fmt.Sprintf("addresses.%d.address", i)
		prefix, err := ParsePrefix(addr.Address, addr.PrefixLength)
		if err != nil {
			continue // already reported by the static phase
		}

		for _, l := range st.Links {
			if l.Name == in.InterfaceName {
				continue
			}
			for _, existing := range l.Addresses {
				if existing.Address == prefix.Addr().String() {
					errs.Add(field, CodeAddressConflict,
						i18n.T(ctx, "%s is already assigned to the interface %q.", existing.Address, l.Name),
						map[string]any{"interface_name": l.Name})
				}
			}
		}

		for _, existing := range st.Tunnels {
			if existing.TunnelID == in.TunnelID {
				continue
			}
			for _, stored := range existing.Addresses {
				if strings.EqualFold(strings.TrimSpace(stored.Address), prefix.Addr().String()) {
					errs.Add(field, CodeAddressConflict,
						i18n.T(ctx, "%s is already assigned to the tunnel %q.", stored.Address, existing.InterfaceName),
						map[string]any{"tunnel_id": existing.TunnelID})
				}
			}
		}

		network := prefix.Masked()
		if checkOverlap {
			if route, overlaps := overlappingRoute(network, st.Routes, in.InterfaceName); overlaps {
				if in.Force {
					result.AddWarning(Warning{
						Code: WarnRouteOverlap, Field: field,
						Message: i18n.T(ctx, "The subnet %s overlaps the existing route %s via %s. "+
							"You chose to proceed anyway.", network, route.Destination, route.Device),
						Details: map[string]any{"route": route.Destination, "device": route.Device},
					})
				} else {
					errs.Add(field, CodeRouteOverlap,
						i18n.T(ctx, "The subnet %s overlaps the existing route %s via %s. Choose another "+
							"subnet, or set force to proceed.", network, route.Destination, route.Device),
						map[string]any{"route": route.Destination, "device": route.Device})
				}
			}
		}

		if IsPublicRange(prefix.Addr()) {
			details := map[string]any{"subnet": network.String()}
			if allowPublic || in.Force {
				result.AddWarning(Warning{
					Code: WarnPublicRange, Field: field, Details: details,
					Message: i18n.T(ctx, "The subnet %s is globally routable. Assigning it to a tunnel "+
						"squats on address space belonging to someone else and blackholes those "+
						"destinations from this server.", network),
				})
			} else {
				errs.Add(field, CodePublicRange,
					i18n.T(ctx, "The subnet %s is globally routable. Assigning it to a tunnel squats on "+
						"address space belonging to someone else and blackholes those destinations from "+
						"this server. Enable addressing.allow_public_ranges or set force to proceed.",
						network),
					details)
			}
		}
	}
}

// overlappingRoute finds a route whose destination intersects the subnet.
// Routes belonging to the interface being configured are skipped, since those
// are the tunnel's own.
func overlappingRoute(network netip.Prefix, routes []link.Route, ownDevice string) (link.Route, bool) {
	for _, r := range routes {
		if r.Device == ownDevice || r.IsDefault || r.Destination == "" || r.Destination == "default" {
			continue
		}
		dest, err := netip.ParsePrefix(r.Destination)
		if err != nil {
			continue
		}
		if PrefixesOverlap(network, dest) {
			return r, true
		}
	}
	return link.Route{}, false
}

// checkPool validates the tunnel number against the selected pool, which is
// where the legacy 1-255 limit actually belongs (§7.3).
func (v *Validator) checkPool(ctx context.Context, in TunnelInput, errs *Errors) {
	if in.AddressPoolID == nil || v.Repo == nil {
		return
	}
	pool, err := v.Repo.PoolByID(ctx, *in.AddressPoolID)
	if err != nil {
		errs.Add("address_pool_id", CodeUnknownPool,
			i18n.T(ctx, "Address pool %d does not exist.", *in.AddressPoolID), nil)
		return
	}
	if !pool.IsEnabled {
		errs.Add("address_pool_id", CodeUnknownPool,
			i18n.T(ctx, "The address pool %q is disabled. Enable it before allocating from it.", pool.Title), nil)
	}
}

// adviseMtu computes the §7.6 advisory against the interface the tunnel will
// actually egress through.
//
// tunnel.auto_mtu_from_underlay decides whether the underlay is consulted at
// all. With it off the overhead is still computed and reported — that is the
// arithmetic of the encapsulation and does not depend on any interface — but no
// recommendation is derived and no mismatch warning is raised, because both of
// those are statements about an underlay the operator has asked the panel not
// to read. The setting had no consumer at all, so turning it off changed
// nothing and the panel went on measuring an interface it had been told to
// ignore.
//
// The advice goes back to the operator, so its breakdown is said in the
// request's language.
func (v *Validator) adviseMtu(ctx context.Context, in TunnelInput, st State) MtuAdvice {
	if !v.settingBool("tunnel.auto_mtu_from_underlay", true) {
		return AdviseMtu(in, "", 0).said(ctx)
	}
	device, mtu := underlayOf(in, st)
	return AdviseMtu(in, device, mtu).said(ctx)
}

// underlayOf finds the interface the local endpoint lives on, falling back to
// the default-route interface, which is where the traffic would leave from.
func underlayOf(in TunnelInput, st State) (string, int) {
	if in.BindDevice != "" {
		if l, ok := st.LinkByName(in.BindDevice); ok {
			return l.Name, l.MTU
		}
	}
	local, err := netip.ParseAddr(strings.TrimSpace(in.LocalEndpoint))
	if err == nil {
		local = local.Unmap()
		for _, l := range st.Links {
			for _, addr := range l.Addresses {
				if parsed, perr := netip.ParseAddr(addr.Address); perr == nil && parsed.Unmap() == local {
					return l.Name, l.MTU
				}
			}
		}
	}
	for device := range link.DefaultRouteDevices(st.Routes) {
		if l, ok := st.LinkByName(device); ok {
			return l.Name, l.MTU
		}
	}
	return "", 0
}

// checkLocalEndpointPresent applies the softer half of §7.2. A local endpoint
// that is not on this host is a warning rather than a hard error, because
// floating and failover addresses are legitimate — but proceeding takes force,
// since the far more common cause is a typo, and the resulting tunnel comes up
// and carries nothing.
func (v *Validator) checkLocalEndpointPresent(ctx context.Context, in TunnelInput, st State, errs *Errors, result *Result) {
	local, err := netip.ParseAddr(strings.TrimSpace(in.LocalEndpoint))
	if err != nil {
		return // already reported by the static phase
	}
	local = local.Unmap()
	for _, l := range st.Links {
		for _, addr := range l.Addresses {
			if parsed, perr := netip.ParseAddr(addr.Address); perr == nil && parsed.Unmap() == local {
				return
			}
		}
	}

	details := map[string]any{"local_endpoint": local.String()}
	if in.Force {
		result.AddWarning(Warning{
			Code: WarnLocalEndpointNotFound, Field: "local_endpoint", Details: details,
			Message: i18n.T(ctx, "The local endpoint %s is not currently assigned to any interface on "+
				"this server. That is legitimate for a floating or failover address, but if it is a typo "+
				"the tunnel will come up and carry no traffic. You chose to proceed anyway.", local),
		})
		return
	}
	errs.Add("local_endpoint", CodeInvalidEndpoint,
		i18n.T(ctx, "The local endpoint %s is not currently assigned to any interface on this server. "+
			"That is legitimate for a floating or failover address, but if it is a typo the tunnel will "+
			"come up and carry no traffic. Set force to proceed.", local),
		details)
}

// addKeyWarnings reports the two key mistakes that produce a tunnel which comes
// up locally and carries nothing.
func (v *Validator) addKeyWarnings(ctx context.Context, in TunnelInput, result *Result) {
	switch {
	case in.IKey == nil && in.OKey == nil:
		result.AddWarning(Warning{
			Code: WarnNoKey, Field: "ikey",
			Message: i18n.T(ctx, "This tunnel has no GRE key. That is valid, but both ends must agree, and "+
				"a keyed tunnel is easier to tell apart from another one between the same two addresses."),
		})
	case !sameKey(in.IKey, in.OKey):
		result.AddWarning(Warning{
			Code: WarnKeyMismatch, Field: "okey",
			Message: i18n.T(ctx, "The inbound and outbound GRE keys differ. That is supported, but the far "+
				"end must mirror them exactly: its inbound key must equal this outbound key and the "+
				"reverse."),
		})
	}
	if in.IKey != nil && *in.IKey == LegacyDefaultKey && in.OKey != nil && *in.OKey == LegacyDefaultKey {
		result.AddWarning(Warning{
			Code: WarnLegacyDefaultKey, Field: "ikey",
			Message: i18n.T(ctx, "The GRE key %d is the one the install script this panel replaces "+
				"shipped to every user. Change it unless you are matching an existing tunnel.",
				int64(LegacyDefaultKey)),
		})
	}
}

// LegacyDefaultKey is the GRE key the script this panel replaces used for every
// tunnel of every one of its users (§1).
const LegacyDefaultKey int64 = 2749365187

func (v *Validator) settingBool(key string, def bool) bool {
	if v.Settings == nil {
		return def
	}
	return v.Settings.Bool(key)
}

// AsErrors extracts the field-level failures from an error, if it carries any.
func AsErrors(err error) (*Errors, bool) {
	var errs *Errors
	if errors.As(err, &errs) {
		return errs, true
	}
	return nil, false
}

// AsAdoptable extracts an adoption suggestion from an error, if it is one.
func AsAdoptable(err error) (*AdoptableError, bool) {
	var adoptable *AdoptableError
	if errors.As(err, &adoptable) {
		return adoptable, true
	}
	return nil, false
}

// GreKeyToDotted renders a GRE key in the dotted-quad form iproute2 prints
// (§2). The panel always shows the operator the integer; this exists for the
// fallback path, for adopting a tunnel created by the legacy script, and for
// explaining what `ip -d link show` is displaying.
func GreKeyToDotted(key uint32) string { return link.KeyToDotted(key) }

// GreKeyFromDotted parses a GRE key from either the dotted-quad form or a plain
// integer.
func GreKeyFromDotted(s string) (uint32, error) { return link.KeyFromDotted(s) }

// FormatGreKey renders a key for display: always the integer (§2).
func FormatGreKey(key *int64) string {
	if key == nil {
		return "none"
	}
	return strconv.FormatInt(*key, 10)
}
