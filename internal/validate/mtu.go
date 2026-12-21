package validate

import (
	"context"

	"github.com/sageparadax/Tunnel-Panel/internal/i18n"
	"github.com/sageparadax/Tunnel-Panel/internal/link"
)

// Encapsulation sizes in bytes (§7.6).
const (
	// GreBaseHeader is the GRE header with no optional fields.
	GreBaseHeader = 4
	// GreKeyField, GreChecksumField and GreSequenceField are the optional GRE
	// header fields, each four bytes when present.
	GreKeyField      = 4
	GreChecksumField = 4
	GreSequenceField = 4
	// OuterIPv4Header and OuterIPv6Header are the outer delivery headers.
	OuterIPv4Header = 20
	OuterIPv6Header = 40
	// IPIPS overhead is a bare outer IPv4 header with no GRE header.
	IPIPOverhead = 20
	// SITOverhead is a bare outer IPv4 header; the IPv6 inner packet is the
	// payload, not additional encapsulation.
	SITOverhead = 20
	// ERSPANOverhead is the overhead of an ERSPAN v1 tunnel, the default
	// version: the outer IPv4 header, the eight-byte GRE header and the ERSPAN
	// v1 header. ERSPAN v2 carries a larger header; see erspanOverhead.
	ERSPANOverhead = OuterIPv4Header + ErspanGreHeader + ErspanV1Header
	// ErspanGreHeader is the GRE header ERSPAN v1 and v2 write. erspan_validate
	// requires the sequence number for those versions, and erspan_tunnel_init
	// sets tun_hlen to 8 accordingly: the base header plus the sequence field.
	ErspanGreHeader = GreBaseHeader + GreSequenceField
	// ERSPAN v1 (type II) and v2 (type III) headers, after the GRE header.
	ErspanV1Header = 8
	ErspanV2Header = 12
	// BareUDPOverhead is the outer IPv4 header plus the UDP header.
	BareUDPOverhead = OuterIPv4Header + UDPHeader
	// UDPHeader is the fixed UDP header size.
	UDPHeader = 8
)

// MtuBounds are the accepted MTU range (§7.3).
const (
	MinMtu = 576
	MaxMtu = 9216
)

// OverheadInput is the subset of a tunnel that decides its encapsulation
// overhead.
type OverheadInput struct {
	Kind     string
	HasKey   bool
	Checksum bool
	Sequence bool
	// ErspanVersion selects the ERSPAN header size. Nil is the kernel's
	// default, version 1.
	ErspanVersion *int
}

// Overhead computes the encapsulation cost of a tunnel in bytes (§7.6).
//
// For IPv4 GRE with a key and neither checksum nor sequence numbers this is
// 20 + 4 + 4 = 28, so the correct MTU over a 1500-byte underlay is 1472 — which
// is what the legacy script hardcoded, and is right.
func Overhead(in OverheadInput) int {
	switch {
	case link.IsBareUDPKind(in.Kind):
		return BareUDPOverhead
	case link.IsERSPANKind(in.Kind):
		return erspanOverhead(in.ErspanVersion)
	case in.Kind == link.KindIPIP:
		return IPIPOverhead
	case in.Kind == link.KindSIT:
		return SITOverhead
	}
	total := GreBaseHeader
	if in.HasKey {
		total += GreKeyField
	}
	if in.Checksum {
		total += GreChecksumField
	}
	if in.Sequence {
		total += GreSequenceField
	}
	if link.IsIPv6Kind(in.Kind) {
		return total + OuterIPv6Header
	}
	return total + OuterIPv4Header
}

// erspanOverhead is the outer IPv4 header, the GRE header and the ERSPAN
// header of the selected version. ERSPAN runs over GRE with a mandatory
// sequence number, so the GRE header is eight bytes (base header plus sequence
// field); only version zero (type I), which carries no ERSPAN header at all,
// writes the bare four-byte one. A nil version is v1, the kernel default.
func erspanOverhead(version *int) int {
	return OuterIPv4Header + erspanGREHeaderBytes(version) + erspanHeaderBytes(version)
}

// erspanGREHeaderBytes is the size of the GRE header ERSPAN writes for a
// version, with zero and nil handled as the kernel handles them: nil is v1,
// the kernel default.
func erspanGREHeaderBytes(version *int) int {
	if version == nil {
		return ErspanGreHeader
	}
	return erspanGREHeaderBytesFor(*version)
}

// erspanGREHeaderBytesFor is erspanGREHeaderBytes for a known version: the
// base header plus the mandatory sequence field for v1 and v2, the bare base
// header for v0 (type I).
func erspanGREHeaderBytesFor(version int) int {
	if version == 0 {
		return GreBaseHeader
	}
	return ErspanGreHeader
}

// erspanHeaderBytes is the ERSPAN header size for a version, with zero and nil
// handled as the kernel handles them: nil defaults to v1.
func erspanHeaderBytes(version *int) int {
	if version == nil {
		return ErspanV1Header
	}
	return erspanHeaderBytesFor(*version)
}

// erspanHeaderBytesFor is erspanHeaderBytes for a known version.
func erspanHeaderBytesFor(version int) int {
	switch version {
	case 0:
		return 0
	case 2:
		return ErspanV2Header
	}
	return ErspanV1Header
}

// OverheadOf computes the overhead of a request. A checksum or sequence number
// on either direction costs the field, because the header carrying it is the
// same header in both cases.
func OverheadOf(in TunnelInput) int {
	var version *int
	if in.ErspanVersion != nil {
		v := int(*in.ErspanVersion)
		version = &v
	}
	return Overhead(OverheadInput{
		Kind:          in.Kind(),
		HasKey:        in.HasKey(),
		Checksum:      in.HasInputChecksum || in.HasOutputChecksum,
		Sequence:      in.HasInputSequence || in.HasOutputSequence,
		ErspanVersion: version,
	})
}

// MtuAdvice reports the computed recommendation alongside the operator's
// choice. The recommendation is never applied silently: overriding an explicit
// choice would be exactly the kind of hidden policy this panel avoids (§7.6).
type MtuAdvice struct {
	// Requested is the MTU the operator asked for.
	Requested int `json:"requested"`
	// Overhead is the encapsulation cost in bytes.
	Overhead int `json:"overhead"`
	// UnderlayMtu is the MTU of the interface the tunnel egresses through, or 0
	// when it could not be determined.
	UnderlayMtu int `json:"underlay_mtu"`
	// UnderlayDevice names that interface.
	UnderlayDevice string `json:"underlay_device,omitempty"`
	// Recommended is UnderlayMtu - Overhead, or 0 when the underlay is unknown.
	Recommended int `json:"recommended"`
	// Matches reports whether the requested MTU equals the recommendation.
	Matches bool `json:"matches"`
	// Breakdown explains the overhead term by term, for display.
	Breakdown []MtuTerm `json:"breakdown"`
}

// MtuTerm is one component of the overhead.
type MtuTerm struct {
	Name  string `json:"name"`
	Bytes int    `json:"bytes"`
}

// AdviseMtu computes the advisory for a request against the observed underlay.
func AdviseMtu(in TunnelInput, underlayDevice string, underlayMtu int) MtuAdvice {
	overhead := OverheadOf(in)
	advice := MtuAdvice{
		Requested:      int(in.Mtu),
		Overhead:       overhead,
		UnderlayMtu:    underlayMtu,
		UnderlayDevice: underlayDevice,
		Breakdown:      overheadBreakdown(in),
	}
	if underlayMtu > overhead {
		advice.Recommended = underlayMtu - overhead
		advice.Matches = advice.Recommended == advice.Requested
	}
	return advice
}

// overheadBreakdown names the terms in English. They are marked for translation
// and said in the operator's language by said, once there is a request to take
// the language from.
func overheadBreakdown(in TunnelInput) []MtuTerm {
	switch {
	case in.IsBareUDP():
		return []MtuTerm{
			{Name: i18n.N("outer IPv4 header"), Bytes: OuterIPv4Header},
			{Name: i18n.N("UDP header"), Bytes: BareUDPOverhead - OuterIPv4Header},
		}
	case in.IsERSPAN():
		header := ErspanV1Header
		gre := ErspanGreHeader
		if in.ErspanVersion != nil {
			header = erspanHeaderBytesFor(int(*in.ErspanVersion))
			gre = erspanGREHeaderBytesFor(int(*in.ErspanVersion))
		}
		terms := []MtuTerm{
			{Name: i18n.N("outer IPv4 header"), Bytes: OuterIPv4Header},
			{Name: i18n.N("GRE base header"), Bytes: GreBaseHeader},
		}
		// v1 and v2 carry the sequence number the kernel requires; v0 (type I)
		// does not, so its GRE header stays four bytes.
		if gre != GreBaseHeader {
			terms = append(terms, MtuTerm{Name: i18n.N("GRE sequence number"), Bytes: GreSequenceField})
		}
		return append(terms, MtuTerm{Name: i18n.N("ERSPAN header"), Bytes: header})
	case in.Kind() == link.KindIPIP:
		return []MtuTerm{{Name: i18n.N("outer IPv4 header"), Bytes: IPIPOverhead}}
	case in.Kind() == link.KindSIT:
		return []MtuTerm{{Name: i18n.N("outer IPv4 header"), Bytes: SITOverhead}}
	}
	outer := MtuTerm{Name: i18n.N("outer IPv4 header"), Bytes: OuterIPv4Header}
	if in.IsIPv6() {
		outer = MtuTerm{Name: i18n.N("outer IPv6 header"), Bytes: OuterIPv6Header}
	}
	terms := []MtuTerm{outer, {Name: i18n.N("GRE base header"), Bytes: GreBaseHeader}}
	if in.HasKey() {
		terms = append(terms, MtuTerm{Name: i18n.N("GRE key"), Bytes: GreKeyField})
	}
	if in.HasInputChecksum || in.HasOutputChecksum {
		terms = append(terms, MtuTerm{Name: i18n.N("GRE checksum"), Bytes: GreChecksumField})
	}
	if in.HasInputSequence || in.HasOutputSequence {
		terms = append(terms, MtuTerm{Name: i18n.N("GRE sequence number"), Bytes: GreSequenceField})
	}
	return terms
}

// said returns the advice with its breakdown named in the language ctx
// carries.
func (a MtuAdvice) said(ctx context.Context) MtuAdvice {
	terms := make([]MtuTerm, len(a.Breakdown))
	for i, term := range a.Breakdown {
		terms[i] = MtuTerm{Name: i18n.Tr(ctx, term.Name), Bytes: term.Bytes}
	}
	a.Breakdown = terms
	return a
}

// Warning turns a mismatched advisory into the warning the response carries.
// It returns false when the requested MTU is the recommended one.
//
// With no request to take a language from, the warning is said in the panel's
// own.
func (a MtuAdvice) Warning() (Warning, bool) { return a.warning(context.Background()) }

// warning is Warning said in the language ctx carries.
func (a MtuAdvice) warning(ctx context.Context) (Warning, bool) {
	if a.Recommended == 0 || a.Matches {
		return Warning{}, false
	}
	message := i18n.T(ctx, "The MTU %d is above the %d computed from the %s underlay MTU of %d minus %d "+
		"bytes of encapsulation overhead, so packets at the tunnel MTU will need fragmenting or will be "+
		"dropped. The value you chose has been kept.",
		a.Requested, a.Recommended, a.UnderlayDevice, a.UnderlayMtu, a.Overhead)
	if a.Requested < a.Recommended {
		message = i18n.T(ctx, "The MTU %d is below the %d computed from the %s underlay MTU of %d minus %d "+
			"bytes of encapsulation overhead, so the tunnel will carry smaller packets than the path "+
			"allows. The value you chose has been kept.",
			a.Requested, a.Recommended, a.UnderlayDevice, a.UnderlayMtu, a.Overhead)
	}
	return Warning{
		Code:    WarnMtuAdvisory,
		Field:   "mtu",
		Message: message,
		Details: map[string]any{
			"requested":       a.Requested,
			"recommended":     a.Recommended,
			"overhead":        a.Overhead,
			"underlay_mtu":    a.UnderlayMtu,
			"underlay_device": a.UnderlayDevice,
		},
	}, true
}
