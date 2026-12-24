package link

import (
	"context"
	"errors"
	"testing"

	"github.com/drs/gre-panel/internal/exec"
)

func TestIPRoute2VersionDetection(t *testing.T) {
	tests := []struct {
		name string
		out  string
		err  error
		want string
	}{
		{name: "standard output", out: "ip utility, iproute2-6.8.0, libbpf 1.4.0\n", want: "6.8.0"},
		{name: "version suffix", out: "ip utility, iproute2-5.15.0-1ubuntu1\n", want: "5.15.0-1ubuntu1"},
		{name: "unrecognized output", out: "ip utility version unknown"},
		{name: "command failure", out: "ip utility", err: errors.New("failed")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runner := exec.NewFakeRunner()
			runner.Handler = func(argv []string) (exec.Result, error) {
				if len(argv) != 2 || argv[0] != "/sbin/ip" || argv[1] != "-Version" {
					t.Fatalf("argv = %v, want /sbin/ip -Version", argv)
				}
				return exec.Result{Stdout: tt.out}, tt.err
			}
			command := NewIPCommand("/sbin/ip", runner)
			if got := command.DetectVersion(context.Background()); got != tt.want {
				t.Errorf("DetectVersion() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestIPRoute2TunnelTypeProbeIsConservative(t *testing.T) {
	tests := []struct {
		name string
		out  string
		err  error
		want string
	}{
		{name: "recognized type", out: "Usage: ip link add TYPE ... type gre", want: CapabilitySupported},
		{name: "unknown type despite nonzero exit", out: "Error: Unknown device type.", err: errors.New("exit 255"), want: CapabilityUnsupported},
		{name: "unrecognized output", out: "new iproute2 help output", want: CapabilityUnknown},
		{name: "empty output on failure", err: errors.New("failed"), want: CapabilityUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runner := exec.NewFakeRunner()
			runner.Handler = func(argv []string) (exec.Result, error) {
				if len(argv) != 4 || argv[1] != "link" || argv[2] != "help" || argv[3] != KindGRE {
					t.Fatalf("argv = %v, want ip link help gre", argv)
				}
				return exec.Result{Stdout: tt.out}, tt.err
			}
			command := NewIPCommand("/sbin/ip", runner)
			if got := command.ProbeTunnelType(context.Background(), KindGRE); got != tt.want {
				t.Errorf("ProbeTunnelType() = %q, want %q", got, tt.want)
			}
			if got := command.ProbeTunnelType(context.Background(), "unknown"); got != CapabilityUnknown {
				t.Errorf("unknown type probe = %q, want %q", got, CapabilityUnknown)
			}
			if got := len(runner.Calls()); got != 1 {
				t.Errorf("probe ran %d commands, want 1 (unknown types must not execute)", got)
			}
		})
	}
}

func TestIPCommandCapabilitiesReportDetectedTunnelSupport(t *testing.T) {
	runner := exec.NewFakeRunner()
	runner.Handler = func(argv []string) (exec.Result, error) {
		if len(argv) == 2 && argv[1] == "-Version" {
			return exec.Result{Stdout: "ip utility, iproute2-6.8.0\n"}, nil
		}
		if len(argv) == 4 && argv[1] == "link" && argv[2] == "help" {
			if argv[3] == KindERSPAN {
				return exec.Result{Stderr: "Error: Unknown device type"}, errors.New("exit 255")
			}
			return exec.Result{Stdout: "Usage: ip link add TYPE ..."}, nil
		}
		t.Fatalf("unexpected command: %v", argv)
		return exec.Result{}, nil
	}
	command := NewIPCommand("/sbin/ip", runner)
	if got := command.DetectVersion(context.Background()); got != "6.8.0" {
		t.Fatalf("detected version = %q, want 6.8.0", got)
	}
	command.DetectCapabilities(context.Background())

	caps := command.Capabilities()
	if caps.Version != "6.8.0" {
		t.Errorf("reported version = %q, want 6.8.0", caps.Version)
	}
	if got := caps.TunnelTypes[KindGRE]; !got.Supported || got.State != CapabilitySupported {
		t.Errorf("GRE support = %+v, want supported", got)
	}
	if got := caps.TunnelTypes[KindERSPAN]; got.Supported || got.State != CapabilityUnsupported {
		t.Errorf("ERSPAN support = %+v, want explicitly unsupported", got)
	}
}

// These fixtures reproduce the objects `ip -d -j link show` prints on iproute2:
// the ERSPAN and BareUDP attributes use snake_case keys, and the hardware id and
// firewall mark are rendered as hexadecimal strings.

func TestParseLinksReadsRealErspanJSON(t *testing.T) {
	const raw = `[{"ifindex":10,"ifname":"erspan-a-1","flags":["POINTOPOINT","NOARP"],
	  "mtu":1472,"operstate":"UNKNOWN","link_type":"ether",
	  "linkinfo":{"info_kind":"erspan","info_data":{
	    "erspan_ver":2,"erspan_index":0,"erspan_dir":"egress","erspan_hwid":"0x3",
	    "remote":"198.51.100.20","local":"203.0.113.10","ttl":255,
	    "tos":"inherit","pmtudisc":false}}}]`

	links, err := parseLinks([]byte(raw))
	if err != nil {
		t.Fatalf("parsing failed: %v", err)
	}
	if len(links) != 1 || links[0].Tunnel == nil {
		t.Fatalf("tunnel attributes were not decoded: %+v", links)
	}
	got := links[0].Tunnel
	if got.ErspanVersion == nil || *got.ErspanVersion != 2 {
		t.Fatalf("erspan version = %v, want 2", got.ErspanVersion)
	}
	if got.ErspanIndex == nil || *got.ErspanIndex != 0 {
		t.Fatalf("erspan index = %v, want 0", got.ErspanIndex)
	}
	if got.ErspanDirection != "egress" {
		t.Fatalf("erspan direction = %q, want egress", got.ErspanDirection)
	}
	if got.ErspanHardwareID == nil || *got.ErspanHardwareID != 3 {
		t.Fatalf(`erspan hardware id = %v, want 3 from "0x3"`, got.ErspanHardwareID)
	}
}

func TestParseLinksReadsRealErspanV1JSON(t *testing.T) {
	const raw = `[{"ifindex":11,"ifname":"erspan-a-2","link_type":"ether",
	  "linkinfo":{"info_kind":"erspan","info_data":{
	    "erspan_ver":1,"erspan_index":1048575,
	    "remote":"198.51.100.20","local":"203.0.113.10","ttl":64,"tos":"inherit"}}}]`

	links, err := parseLinks([]byte(raw))
	if err != nil {
		t.Fatalf("parsing failed: %v", err)
	}
	if len(links) != 1 || links[0].Tunnel == nil {
		t.Fatalf("tunnel attributes were not decoded: %+v", links)
	}
	got := links[0].Tunnel
	if got.ErspanVersion == nil || *got.ErspanVersion != 1 {
		t.Fatalf("erspan version = %v, want 1", got.ErspanVersion)
	}
	if got.ErspanIndex == nil || *got.ErspanIndex != 1048575 {
		t.Fatalf("erspan index = %v, want 1048575", got.ErspanIndex)
	}
}

func TestParseLinksReadsRealBareUDPJSON(t *testing.T) {
	const raw = `[{"ifindex":12,"ifname":"bareudp-a-1","link_type":"ether",
	  "linkinfo":{"info_kind":"bareudp","info_data":{
	    "dstport":4556,"srcportmin":4557,"ethertype":"0x88be"}}}]`

	links, err := parseLinks([]byte(raw))
	if err != nil {
		t.Fatalf("parsing failed: %v", err)
	}
	if len(links) != 1 || links[0].Tunnel == nil {
		t.Fatalf("tunnel attributes were not decoded: %+v", links)
	}
	got := links[0].Tunnel
	if got.BareUDPPort == nil || *got.BareUDPPort != 4556 {
		t.Fatalf("bareudp dstport = %v, want 4556", got.BareUDPPort)
	}
	if got.BareUDPSrcPort == nil || *got.BareUDPSrcPort != 4557 {
		t.Fatalf("bareudp srcportmin = %v, want 4557", got.BareUDPSrcPort)
	}
	if got.BareUDPEtherType != "0x88be" {
		t.Fatalf("bareudp ethertype = %q, want 0x88be", got.BareUDPEtherType)
	}
}

func TestParseLinksReadsHexFwMark(t *testing.T) {
	const raw = `[{"ifindex":13,"ifname":"gre-a-9","link_type":"gre",
	  "linkinfo":{"info_kind":"gre","info_data":{
	    "remote":"198.51.100.20","local":"203.0.113.10","ttl":64,
	    "tos":"inherit","fwmark":"0x2a"}}}]`

	links, err := parseLinks([]byte(raw))
	if err != nil {
		t.Fatalf("parsing failed: %v", err)
	}
	if len(links) != 1 || links[0].Tunnel == nil {
		t.Fatalf("tunnel attributes were not decoded: %+v", links)
	}
	if got := links[0].Tunnel.FwMark; got == nil || *got != 42 {
		t.Fatalf(`fwmark = %v, want 42 from "0x2a"`, got)
	}
}

func TestFlexIntReadsHexWords(t *testing.T) {
	cases := []struct {
		raw   string
		value int
		word  string
	}{
		{`"0x3"`, 3, "0x3"},
		{`"inherit"`, 0, "inherit"},
		{`42`, 42, ""},
		{`"1048575"`, 1048575, "1048575"},
	}
	for _, tc := range cases {
		var got flexInt
		if err := got.UnmarshalJSON([]byte(tc.raw)); err != nil {
			t.Fatalf("parsing %s failed: %v", tc.raw, err)
		}
		if !got.Set || got.Value != tc.value || got.Word != tc.word {
			t.Fatalf("parsing %s = %+v, want value %d word %q", tc.raw, got, tc.value, tc.word)
		}
	}
}
