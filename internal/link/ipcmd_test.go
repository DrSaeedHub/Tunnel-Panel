package link

import "testing"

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
