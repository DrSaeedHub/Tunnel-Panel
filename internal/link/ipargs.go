package link

import (
	"strconv"
	"strings"
)

// This file is the single place that builds `ip` command lines. Both the
// command-line link manager and the systemd unit renderer use it, which is what
// makes the two paths provably equivalent: the unit file runs exactly the argv
// the fallback manager would have run (§9.4).
//
// Every function returns an argv slice. No function anywhere in this package
// returns a shell string (§17.6).

// CreateArgs builds the `ip link add` invocation for a tunnel.
//
// Two attributes are always stated explicitly rather than left to a default,
// because iproute2 and the netlink path disagree about what the default is and
// the two implementations must produce identical links from one specification:
//
//   - path MTU discovery, which iproute2 turns on when the keyword is absent
//     and the netlink path leaves off;
//   - the type of service, where "inherit" is the kernel's flag value 1 and
//     iproute2 defaults to 0, which means a fixed TOS of zero instead.
//
// Both differences were found by building the same tunnel through each path on
// a real kernel and comparing what came back.
func CreateArgs(ipBin string, spec TunnelSpec) []string {
	argv := []string{ipBin, "link", "add", "name", spec.Name, "type", spec.Kind}

	switch {
	case IsERSPANKind(spec.Kind):
		return appendErspanArgs(argv, spec)
	case IsBareUDPKind(spec.Kind):
		return appendBareUDPArgs(argv, spec)
	case IsGREFamilyKind(spec.Kind):
		return appendGREArgs(argv, spec)
	default:
		// IPIP and SIT share the plain tunnel form: local/remote, ttl, tos and
		// path MTU discovery, with no key or checksum fields.
		return appendPlainTunnelArgs(argv, spec)
	}
}

// appendCommonTunnelArgs adds the attributes every tunnel kind here carries:
// the endpoints, the TTL, the type of service and path MTU discovery, and the
// optional bind device. They are stated explicitly for the reasons CreateArgs
// documents.
func appendCommonTunnelArgs(argv []string, spec TunnelSpec) []string {
	if spec.Local != "" {
		argv = append(argv, "local", spec.Local)
	}
	if spec.Remote != "" {
		argv = append(argv, "remote", spec.Remote)
	}
	argv = append(argv, "ttl", ttlWord(spec.Ttl))
	argv = append(argv, "tos", tosWord(spec.Tos))
	if spec.IsPathMtuDiscovery {
		argv = append(argv, "pmtudisc")
	} else {
		argv = append(argv, "nopmtudisc")
	}
	if spec.BindDevice != "" {
		argv = append(argv, "dev", spec.BindDevice)
	}
	return argv
}

// appendPlainTunnelArgs builds the `ip link add` form for IPIP and SIT.
//
// iproute2's link_iptnl.c rejects a non-zero TTL combined with nopmtudisc
// ("ttl != 0 and nopmtudisc are incompatible"). Those kinds therefore state
// nopmtudisc only when the TTL is inherited (zero); a configured TTL is kept
// and PMTUD is left to its default. GRE has no such restriction, which is why
// this is not shared with appendCommonTunnelArgs.
func appendPlainTunnelArgs(argv []string, spec TunnelSpec) []string {
	if spec.Local != "" {
		argv = append(argv, "local", spec.Local)
	}
	if spec.Remote != "" {
		argv = append(argv, "remote", spec.Remote)
	}
	argv = append(argv, "ttl", ttlWord(spec.Ttl))
	argv = append(argv, "tos", tosWord(spec.Tos))
	if spec.IsPathMtuDiscovery {
		argv = append(argv, "pmtudisc")
	} else if spec.Ttl <= 0 {
		argv = append(argv, "nopmtudisc")
	}
	if spec.BindDevice != "" {
		argv = append(argv, "dev", spec.BindDevice)
	}
	return argv
}

// appendErspanArgs builds the `ip link add` form for ERSPAN, a GRE variant that
// carries its own version, index, direction and hardware identifier.
//
// The keywords are the ones iproute2's link_gre.c actually accepts:
// erspan_ver, erspan (v1 session index), erspan_dir and erspan_hwid. The v2
// format has no session index, so a configured index is not sent for it.
//
// ERSPAN is still a GRE tunnel, and the kernel's erspan_validate requires the
// GRE sequence and key flags (flags == GRE_SEQ|GRE_KEY) for v1 and v2. Those
// flags are raised by iproute2's `seq` and `key`/`ikey`/`okey` words, so they
// are always sent. `iseq`/`oseq` are boolean in link_gre.c — they carry no key
// of their own — so an asymmetric pair is spelled `seq ikey <in> okey <out>`,
// which raises GRE_SEQ and GRE_KEY on both directions.
func appendErspanArgs(argv []string, spec TunnelSpec) []string {
	version := 0
	if spec.ErspanVersion != nil {
		version = *spec.ErspanVersion
		argv = append(argv, "erspan_ver", strconv.Itoa(version))
	}
	switch version {
	case 2:
		if spec.ErspanDirection != "" {
			argv = append(argv, "erspan_dir", spec.ErspanDirection)
		}
		if spec.ErspanHardwareID != nil {
			argv = append(argv, "erspan_hwid", strconv.Itoa(*spec.ErspanHardwareID))
		}
	default:
		// v1 (and the implicit default) takes the 20-bit session index.
		if spec.ErspanIndex != nil && *spec.ErspanIndex >= 1 && *spec.ErspanIndex <= 1048575 {
			argv = append(argv, "erspan", strconv.Itoa(*spec.ErspanIndex))
		}
	}
	argv = appendErspanSequenceAndKey(argv, spec)
	return appendCommonTunnelArgs(argv, spec)
}

// appendErspanSequenceAndKey raises GRE_SEQ and GRE_KEY for an ERSPAN tunnel.
// The keys come from the specification's GRE keys; an absent key is treated as
// the kernel's zero, which still satisfies the "key flag is set" requirement.
func appendErspanSequenceAndKey(argv []string, spec TunnelSpec) []string {
	var inKey, outKey uint32
	if spec.IKey != nil {
		inKey = *spec.IKey
	}
	if spec.OKey != nil {
		outKey = *spec.OKey
	}

	argv = append(argv, "seq")
	if inKey == outKey {
		// `key` sets both directions to the same value and raises GRE_KEY on
		// both, which is the symmetric form iproute2 prints back.
		return append(argv, "key", strconv.FormatUint(uint64(inKey), 10))
	}
	return append(argv,
		"ikey", strconv.FormatUint(uint64(inKey), 10),
		"okey", strconv.FormatUint(uint64(outKey), 10))
}

// appendBareUDPArgs builds the `ip link add` form for BareUDP.
//
// iproute2's iplink_bareudp.c accepts only dstport, ethertype, srcportmin and
// [no]multiproto. BareUDP has no local/remote pair, TTL, TOS or PMTUD, so the
// common tunnel attributes must not be appended. The model's source port is the
// minimum of the permitted range, which is what srcportmin means.
func appendBareUDPArgs(argv []string, spec TunnelSpec) []string {
	if spec.BareUDPPort != nil {
		argv = append(argv, "dstport", strconv.Itoa(*spec.BareUDPPort))
	}
	if spec.BareUDPEtherType != "" {
		argv = append(argv, "ethertype", spec.BareUDPEtherType)
	}
	if spec.BareUDPSrcPort != nil {
		argv = append(argv, "srcportmin", strconv.Itoa(*spec.BareUDPSrcPort))
	}
	return argv
}

// appendGREArgs builds the `ip link add` form for the GRE family, which carries
// keys, checksum and sequence flags in addition to the common attributes.
func appendGREArgs(argv []string, spec TunnelSpec) []string {
	if spec.Local != "" {
		argv = append(argv, "local", spec.Local)
	}
	if spec.Remote != "" {
		argv = append(argv, "remote", spec.Remote)
	}
	if IsIPv6Kind(spec.Kind) {
		hop := spec.Ttl
		if spec.HopLimit != nil {
			hop = *spec.HopLimit
		}
		argv = append(argv, "hoplimit", ttlWord(hop))
	} else {
		argv = append(argv, "ttl", ttlWord(spec.Ttl))
	}

	argv = append(argv, "tos", tosWord(spec.Tos))
	if spec.IKey != nil {
		argv = append(argv, "ikey", strconv.FormatUint(uint64(*spec.IKey), 10))
	}
	if spec.OKey != nil {
		argv = append(argv, "okey", strconv.FormatUint(uint64(*spec.OKey), 10))
	}
	if spec.HasInputChecksum {
		argv = append(argv, "icsum")
	}
	if spec.HasOutputChecksum {
		argv = append(argv, "ocsum")
	}
	if spec.HasInputSequence {
		argv = append(argv, "iseq")
	}
	if spec.HasOutputSequence {
		argv = append(argv, "oseq")
	}

	// IPv6 tunnel modes have no pmtudisc keyword; the encapsulation limit plays
	// the equivalent role there.
	if !IsIPv6Kind(spec.Kind) {
		if spec.IsPathMtuDiscovery {
			argv = append(argv, "pmtudisc")
		} else {
			argv = append(argv, "nopmtudisc")
		}
		if spec.IsIgnoreDf {
			argv = append(argv, "ignore-df")
		}
	} else {
		if spec.EncapLimit != nil {
			argv = append(argv, "encaplimit", strconv.Itoa(*spec.EncapLimit))
		}
		if spec.TrafficClass != "" && spec.TrafficClass != "inherit" {
			argv = append(argv, "tclass", spec.TrafficClass)
		}
		if spec.FlowLabel != "" && spec.FlowLabel != "inherit" {
			argv = append(argv, "flowlabel", spec.FlowLabel)
		}
	}

	if spec.FwMark != nil {
		argv = append(argv, "fwmark", strconv.FormatUint(uint64(*spec.FwMark), 10))
	}
	if spec.BindDevice != "" {
		argv = append(argv, "dev", spec.BindDevice)
	}
	return argv
}

// tosWord renders the type of service, defaulting to "inherit".
func tosWord(tos string) string {
	if strings.TrimSpace(tos) == "" {
		return "inherit"
	}
	return tos
}

// ttlWord renders a TTL, spelling zero as the kernel's "inherit".
func ttlWord(ttl int) string {
	if ttl <= 0 {
		return "inherit"
	}
	return strconv.Itoa(ttl)
}

// DeleteArgs builds `ip link del <name>`.
func DeleteArgs(ipBin, name string) []string {
	return []string{ipBin, "link", "del", name}
}

// SetMTUArgs builds `ip link set dev <name> mtu <mtu>`.
func SetMTUArgs(ipBin, name string, mtu int) []string {
	return []string{ipBin, "link", "set", "dev", name, "mtu", strconv.Itoa(mtu)}
}

// SetTxQueueLenArgs builds `ip link set dev <name> txqueuelen <n>`.
func SetTxQueueLenArgs(ipBin, name string, length int) []string {
	return []string{ipBin, "link", "set", "dev", name, "txqueuelen", strconv.Itoa(length)}
}

// SetUpArgs builds `ip link set dev <name> up`.
func SetUpArgs(ipBin, name string) []string {
	return []string{ipBin, "link", "set", "dev", name, "up"}
}

// SetDownArgs builds `ip link set dev <name> down`.
func SetDownArgs(ipBin, name string) []string {
	return []string{ipBin, "link", "set", "dev", name, "down"}
}

// AddAddressArgs builds `ip addr add <addr>/<len> [peer <peer>] dev <name>`.
// The peer is named only when the prefix length leaves no room for it in the
// subnet; see Address.NeedsExplicitPeer.
func AddAddressArgs(ipBin, name string, addr Address) []string {
	argv := []string{ipBin, "addr", "add", addr.String()}
	if addr.NeedsExplicitPeer() {
		argv = append(argv, "peer", addr.Peer)
	}
	return append(argv, "dev", name)
}

// DelAddressArgs builds `ip addr del <addr>/<len> [peer <peer>] dev <name>`.
func DelAddressArgs(ipBin, name string, addr Address) []string {
	argv := []string{ipBin, "addr", "del", addr.String()}
	if addr.NeedsExplicitPeer() {
		argv = append(argv, "peer", addr.Peer)
	}
	return append(argv, "dev", name)
}
