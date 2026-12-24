package link

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/drs/gre-panel/internal/exec"
)

func u32(v uint32) *uint32 { return &v }

func TestKeyDottedRoundTrip(t *testing.T) {
	// The verified pair from §2: iproute2 prints the integer key this way.
	if got := KeyToDotted(2749365187); got != "163.223.251.195" {
		t.Fatalf("KeyToDotted(2749365187) = %q, want 163.223.251.195", got)
	}
	got, err := KeyFromDotted("163.223.251.195")
	if err != nil || got != 2749365187 {
		t.Fatalf("KeyFromDotted = %d, %v; want 2749365187", got, err)
	}

	for _, key := range []uint32{0, 1, 255, 256, 65535, 2749365187, 4294967295} {
		back, err := KeyFromDotted(KeyToDotted(key))
		if err != nil || back != key {
			t.Fatalf("round trip of %d gave %d, %v", key, back, err)
		}
	}
}

func TestKeyFromDottedAcceptsIntegersAndRejectsRubbish(t *testing.T) {
	if got, err := KeyFromDotted("2749365187"); err != nil || got != 2749365187 {
		t.Fatalf("plain integer form = %d, %v", got, err)
	}
	for _, bad := range []string{"", "not-a-key", "1.2.3", "1.2.3.4.5", "4294967296", "300.1.1.1"} {
		if _, err := KeyFromDotted(bad); err == nil {
			t.Fatalf("%q was accepted as a GRE key", bad)
		}
	}
}

func TestCreateArgsMatchesTheDocumentedForm(t *testing.T) {
	spec := TunnelSpec{
		Name: "gre-a-7", Kind: KindGRE, Local: "203.0.113.10", Remote: "198.51.100.20",
		Ttl: 255, Tos: "inherit", IKey: u32(2749365187), OKey: u32(2749365187),
	}
	got := strings.Join(CreateArgs("/sbin/ip", spec), " ")
	// The type of service and path MTU discovery are stated even at their
	// defaults, because iproute2 and the netlink path disagree about what those
	// defaults are and the two must produce the same link.
	want := "/sbin/ip link add name gre-a-7 type gre local 203.0.113.10 remote 198.51.100.20 " +
		"ttl 255 tos inherit ikey 2749365187 okey 2749365187 nopmtudisc"
	if got != want {
		t.Fatalf("create argv\n got: %s\nwant: %s", got, want)
	}
}

func TestCreateArgsCarriesEveryOptionalAttribute(t *testing.T) {
	spec := TunnelSpec{
		Name: "gre-b-2", Kind: KindGRE, Local: "203.0.113.10", Remote: "198.51.100.20",
		Ttl: 0, Tos: "0x10", IKey: u32(7), OKey: u32(8),
		HasInputChecksum: true, HasOutputChecksum: true,
		HasInputSequence: true, HasOutputSequence: true,
		IsPathMtuDiscovery: true, IsIgnoreDf: true,
		FwMark: u32(42), BindDevice: "eth0",
	}
	got := strings.Join(CreateArgs("/sbin/ip", spec), " ")
	want := "/sbin/ip link add name gre-b-2 type gre local 203.0.113.10 remote 198.51.100.20 " +
		"ttl inherit tos 0x10 ikey 7 okey 8 icsum ocsum iseq oseq pmtudisc ignore-df fwmark 42 dev eth0"
	if got != want {
		t.Fatalf("create argv\n got: %s\nwant: %s", got, want)
	}
}

func TestCreateArgsForIPv6UsesHopLimit(t *testing.T) {
	hop := 64
	limit := 4
	spec := TunnelSpec{
		Name: "gre6-a-1", Kind: KindIP6GRE, Local: "2001:db8::1", Remote: "2001:db8::2",
		Ttl: 255, HopLimit: &hop, EncapLimit: &limit, FlowLabel: "0x12345",
	}
	got := strings.Join(CreateArgs("/sbin/ip", spec), " ")
	want := "/sbin/ip link add name gre6-a-1 type ip6gre local 2001:db8::1 remote 2001:db8::2 " +
		"hoplimit 64 tos inherit encaplimit 4 flowlabel 0x12345"
	if got != want {
		t.Fatalf("create argv\n got: %s\nwant: %s", got, want)
	}
}

func TestCreateArgsForNewTunnelKinds(t *testing.T) {
	t.Run("ipip", func(t *testing.T) {
		spec := TunnelSpec{
			Name: "ipip-a-1", Kind: KindIPIP, Local: "203.0.113.10", Remote: "198.51.100.20",
			Ttl: 64, Tos: "inherit",
		}
		got := strings.Join(CreateArgs("/sbin/ip", spec), " ")
		// iproute2 refuses "ttl N" together with "nopmtudisc" for IPIP/SIT,
		// so the keyword is dropped when a non-zero TTL is requested and PMTUD
		// is off; the configured TTL is preserved.
		want := "/sbin/ip link add name ipip-a-1 type ipip local 203.0.113.10 remote 198.51.100.20 " +
			"ttl 64 tos inherit"
		if got != want {
			t.Fatalf("create argv\n got: %s\nwant: %s", got, want)
		}
	})

	t.Run("ipip inherit ttl keeps nopmtudisc", func(t *testing.T) {
		spec := TunnelSpec{
			Name: "ipip-a-2", Kind: KindIPIP, Local: "203.0.113.10", Remote: "198.51.100.20",
			Ttl: 0, Tos: "inherit",
		}
		got := strings.Join(CreateArgs("/sbin/ip", spec), " ")
		// With an inherited TTL there is no conflict, so PMTUD can be turned
		// off explicitly.
		want := "/sbin/ip link add name ipip-a-2 type ipip local 203.0.113.10 remote 198.51.100.20 " +
			"ttl inherit tos inherit nopmtudisc"
		if got != want {
			t.Fatalf("create argv\n got: %s\nwant: %s", got, want)
		}
	})

	t.Run("sit non-zero ttl omits nopmtudisc", func(t *testing.T) {
		spec := TunnelSpec{
			Name: "sit-a-2", Kind: KindSIT, Local: "203.0.113.10", Remote: "198.51.100.20",
			Ttl: 64, Tos: "inherit",
		}
		got := strings.Join(CreateArgs("/sbin/ip", spec), " ")
		want := "/sbin/ip link add name sit-a-2 type sit local 203.0.113.10 remote 198.51.100.20 " +
			"ttl 64 tos inherit"
		if got != want {
			t.Fatalf("create argv\n got: %s\nwant: %s", got, want)
		}
	})

	t.Run("sit", func(t *testing.T) {
		spec := TunnelSpec{
			Name: "sit-a-1", Kind: KindSIT, Local: "203.0.113.10", Remote: "198.51.100.20",
			Ttl: 255, Tos: "inherit", IsPathMtuDiscovery: true,
		}
		got := strings.Join(CreateArgs("/sbin/ip", spec), " ")
		want := "/sbin/ip link add name sit-a-1 type sit local 203.0.113.10 remote 198.51.100.20 " +
			"ttl 255 tos inherit pmtudisc"
		if got != want {
			t.Fatalf("create argv\n got: %s\nwant: %s", got, want)
		}
	})

	t.Run("erspan v2", func(t *testing.T) {
		version, index, hardware := 2, 7, 3
		direction := "egress"
		spec := TunnelSpec{
			Name: "erspan-a-1", Kind: KindERSPAN, Local: "203.0.113.10", Remote: "198.51.100.20",
			Ttl: 255, Tos: "inherit", ErspanVersion: &version, ErspanIndex: &index,
			ErspanDirection: direction, ErspanHardwareID: &hardware,
		}
		got := strings.Join(CreateArgs("/sbin/ip", spec), " ")
		// iproute2 accepts erspan_ver/erspan_dir/erspan_hwid; the v2 index is
		// not a create-time parameter and must not be sent. ERSPAN is a GRE
		// variant whose kernel validation requires GRE_SEQ|GRE_KEY, so `seq`
		// and a key are always present; with no configured key the kernel's
		// zero satisfies the flag.
		want := "/sbin/ip link add name erspan-a-1 type erspan erspan_ver 2 erspan_dir egress erspan_hwid 3 " +
			"seq key 0 local 203.0.113.10 remote 198.51.100.20 ttl 255 tos inherit nopmtudisc"
		if got != want {
			t.Fatalf("create argv\n got: %s\nwant: %s", got, want)
		}
	})

	t.Run("erspan v1", func(t *testing.T) {
		version, index := 1, 1048575
		spec := TunnelSpec{
			Name: "erspan-a-2", Kind: KindERSPAN, Local: "203.0.113.10", Remote: "198.51.100.20",
			Ttl: 255, Tos: "inherit", ErspanVersion: &version, ErspanIndex: &index,
		}
		got := strings.Join(CreateArgs("/sbin/ip", spec), " ")
		// Only v1 takes the session index, under the `erspan` keyword.
		want := "/sbin/ip link add name erspan-a-2 type erspan erspan_ver 1 erspan 1048575 " +
			"seq key 0 local 203.0.113.10 remote 198.51.100.20 ttl 255 tos inherit nopmtudisc"
		if got != want {
			t.Fatalf("create argv\n got: %s\nwant: %s", got, want)
		}
	})

	t.Run("erspan equal keys", func(t *testing.T) {
		version, key := 1, 100
		spec := TunnelSpec{
			Name: "erspan-a-3", Kind: KindERSPAN, Local: "203.0.113.10", Remote: "198.51.100.20",
			Ttl: 255, Tos: "inherit", ErspanVersion: &version,
			IKey: u32(uint32(key)), OKey: u32(uint32(key)),
		}
		got := strings.Join(CreateArgs("/sbin/ip", spec), " ")
		// A symmetric pair is the single `key` word, which ips both directions
		// and raises GRE_KEY on both.
		want := "/sbin/ip link add name erspan-a-3 type erspan erspan_ver 1 seq key 100 " +
			"local 203.0.113.10 remote 198.51.100.20 ttl 255 tos inherit nopmtudisc"
		if got != want {
			t.Fatalf("create argv\n got: %s\nwant: %s", got, want)
		}
	})

	t.Run("erspan asymmetric keys", func(t *testing.T) {
		version := 2
		spec := TunnelSpec{
			Name: "erspan-a-4", Kind: KindERSPAN, Local: "203.0.113.10", Remote: "198.51.100.20",
			Ttl: 255, Tos: "inherit", ErspanVersion: &version,
			IKey: u32(11), OKey: u32(22),
		}
		got := strings.Join(CreateArgs("/sbin/ip", spec), " ")
		// `iseq`/`oseq` are boolean in link_gre.c and carry no key, so the
		// distinct keys are spelled `ikey`/`okey`; `seq` raises GRE_SEQ and the
		// key words raise GRE_KEY on both directions.
		want := "/sbin/ip link add name erspan-a-4 type erspan erspan_ver 2 seq ikey 11 okey 22 " +
			"local 203.0.113.10 remote 198.51.100.20 ttl 255 tos inherit nopmtudisc"
		if got != want {
			t.Fatalf("create argv\n got: %s\nwant: %s", got, want)
		}
	})

	t.Run("bareudp", func(t *testing.T) {
		port, srcPort := 4556, 4557
		spec := TunnelSpec{
			Name: "bareudp-a-1", Kind: KindBareUDP, Local: "203.0.113.10", Remote: "198.51.100.20",
			Ttl: 255, Tos: "inherit", BareUDPPort: &port, BareUDPSrcPort: &srcPort,
			BareUDPEtherType: "0x88be",
		}
		got := strings.Join(CreateArgs("/sbin/ip", spec), " ")
		// BareUDP has no endpoints, TTL, TOS or PMTUD; its model source port is
		// the minimum of the range, which iproute2 spells srcportmin.
		want := "/sbin/ip link add name bareudp-a-1 type bareudp dstport 4556 ethertype 0x88be srcportmin 4557"
		if got != want {
			t.Fatalf("create argv\n got: %s\nwant: %s", got, want)
		}
	})

	t.Run("bareudp without source port", func(t *testing.T) {
		port := 4556
		spec := TunnelSpec{
			Name: "bareudp-a-2", Kind: KindBareUDP, BareUDPPort: &port,
			BareUDPEtherType: "0x8847",
		}
		got := strings.Join(CreateArgs("/sbin/ip", spec), " ")
		want := "/sbin/ip link add name bareudp-a-2 type bareudp dstport 4556 ethertype 0x8847"
		if got != want {
			t.Fatalf("create argv\n got: %s\nwant: %s", got, want)
		}
	})
}

func TestTunnelKindsIncludeTheNewTypes(t *testing.T) {
	for _, kind := range []string{KindIPIP, KindSIT, KindERSPAN, KindBareUDP} {
		if !IsTunnelKind(kind) {
			t.Fatalf("%s must be a tunnel kind", kind)
		}
		if IsIPv6Kind(kind) {
			t.Fatalf("%s must not report an IPv6 underlay", kind)
		}
		if IsGREFamilyKind(kind) {
			t.Fatalf("%s must not be in the GRE family", kind)
		}
	}
	if !IsERSPANKind(KindERSPAN) || !IsBareUDPKind(KindBareUDP) {
		t.Fatal("the ERSPAN and BareUDP predicates must recognise their kinds")
	}
}

func TestTunnelManagerCandidateMatrix(t *testing.T) {
	tests := []struct {
		kind string
		want []string
	}{
		{KindGRE, []string{ManagerNetlink, ManagerIP}},
		{KindGRETAP, []string{ManagerNetlink, ManagerIP}},
		{KindIP6GRE, []string{ManagerIP}},
		{KindIP6GRETAP, []string{ManagerIP}},
		{KindIPIP, []string{ManagerNetlink, ManagerIP}},
		{KindSIT, []string{ManagerNetlink, ManagerIP}},
		{KindERSPAN, []string{ManagerIP}},
		{KindBareUDP, []string{ManagerIP}},
	}
	for _, tt := range tests {
		got := TunnelManagerCandidates(tt.kind)
		if len(got) != len(tt.want) {
			t.Fatalf("%s candidates = %v, want %v", tt.kind, got, tt.want)
		}
		for i := range got {
			if got[i] != tt.want[i] {
				t.Fatalf("%s candidates = %v, want %v", tt.kind, got, tt.want)
			}
		}
	}
	if got := TunnelManagerCandidates("unknown"); len(got) != 0 {
		t.Fatalf("unknown type candidates = %v, want none", got)
	}
}

func TestAddressArgs(t *testing.T) {
	addr := Address{Address: "172.17.7.1", PrefixLength: 30, Family: FamilyIPv4}
	if got := strings.Join(AddAddressArgs("/sbin/ip", "gre-a-7", addr), " "); got !=
		"/sbin/ip addr add 172.17.7.1/30 dev gre-a-7" {
		t.Fatalf("add address argv = %q", got)
	}
	// On a /30 the peer already sits inside the subnet, so naming it would
	// produce a host address plus a route instead of a connected subnet — a
	// different layout from the one the tunnels being adopted already have.
	addr.Peer = "172.17.7.2"
	if got := strings.Join(DelAddressArgs("/sbin/ip", "gre-a-7", addr), " "); got !=
		"/sbin/ip addr del 172.17.7.1/30 dev gre-a-7" {
		t.Fatalf("del address argv = %q", got)
	}

	// A host address genuinely needs the peer spelled out.
	host := Address{Address: "172.17.7.1", PrefixLength: 32, Peer: "172.17.7.2", Family: FamilyIPv4}
	if !host.NeedsExplicitPeer() {
		t.Fatal("a /32 assignment needs its peer named")
	}
	if got := strings.Join(AddAddressArgs("/sbin/ip", "gre-a-7", host), " "); got !=
		"/sbin/ip addr add 172.17.7.1/32 peer 172.17.7.2 dev gre-a-7" {
		t.Fatalf("host address argv = %q", got)
	}
	if (Address{Address: "fd00::1", PrefixLength: 127, Peer: "fd00::", Family: FamilyIPv6}).NeedsExplicitPeer() {
		t.Fatal("a /127 assignment carries its peer in the subnet")
	}
}

// The fixture is the output shape verified on the real server in §2, including
// the dotted-quad keys and the operational state UNKNOWN of a healthy tunnel.
const verifiedLinkJSON = `[{"ifindex":42,"ifname":"gre-a-42","flags":["POINTOPOINT","NOARP","UP","LOWER_UP"],
  "mtu":1472,"operstate":"UNKNOWN","link_type":"gre","txqlen":1000,
  "remote":"185.199.108.153","local":"203.0.113.10","ttl":255,
  "ikey":"163.223.251.195","okey":"163.223.251.195",
  "stats64":{"rx":{"bytes":100,"packets":2,"errors":0,"dropped":0},
             "tx":{"bytes":200,"packets":4,"errors":0,"dropped":1}}}]`

func TestParseLinksFlattenedShape(t *testing.T) {
	links, err := parseLinks([]byte(verifiedLinkJSON))
	if err != nil {
		t.Fatalf("parsing failed: %v", err)
	}
	if len(links) != 1 {
		t.Fatalf("parsed %d links, want 1", len(links))
	}
	l := links[0]
	if l.Name != "gre-a-42" || l.Kind != KindGRE || l.MTU != 1472 {
		t.Fatalf("link decoded wrongly: %+v", l)
	}
	if l.OperState != "UNKNOWN" {
		t.Fatalf("operational state = %q; a healthy GRE tunnel reports UNKNOWN", l.OperState)
	}
	if !l.IsUp || !l.IsLowerUp {
		t.Fatal("UP and LOWER_UP must be derived from the flag list")
	}
	if l.Tunnel == nil {
		t.Fatal("tunnel attributes were not decoded")
	}
	if l.Tunnel.Local != "203.0.113.10" || l.Tunnel.Remote != "185.199.108.153" || l.Tunnel.Ttl != 255 {
		t.Fatalf("tunnel attributes decoded wrongly: %+v", l.Tunnel)
	}
	if l.Tunnel.IKey == nil || *l.Tunnel.IKey != 2749365187 {
		t.Fatalf("ikey = %v, want the integer 2749365187", l.Tunnel.IKey)
	}
	if l.Tunnel.OKey == nil || *l.Tunnel.OKey != 2749365187 {
		t.Fatalf("okey = %v, want the integer 2749365187", l.Tunnel.OKey)
	}
	if l.Statistics == nil || l.Statistics.RxBytes != 100 || l.Statistics.TxDropped != 1 {
		t.Fatalf("statistics decoded wrongly: %+v", l.Statistics)
	}
}

func TestParseLinksNestedShape(t *testing.T) {
	const nested = `[{"ifindex":3,"ifname":"gre-b-1","flags":["POINTOPOINT","UP"],"mtu":1400,
	  "operstate":"UNKNOWN","link_type":"gre",
	  "linkinfo":{"info_kind":"gre","info_data":{"remote":"198.51.100.1","local":"203.0.113.1",
	    "ttl":"inherit","ikey":"0.0.0.7","icsum":true,"oseq":true,"pmtudisc":false}}},
	 {"ifindex":1,"ifname":"lo","flags":["LOOPBACK","UP"],"mtu":65536,"operstate":"UNKNOWN","link_type":"loopback"},
	 {"ifindex":2,"ifname":"eth0","flags":["BROADCAST","UP"],"mtu":1500,"operstate":"UP","link_type":"ether"},
	 {"ifindex":4,"ifname":"br0","flags":["BROADCAST","UP"],"mtu":1500,"operstate":"UP","link_type":"ether",
	  "linkinfo":{"info_kind":"bridge"}}]`

	links, err := parseLinks([]byte(nested))
	if err != nil {
		t.Fatalf("parsing failed: %v", err)
	}
	byName := ByName(links)

	gre := byName["gre-b-1"]
	if gre.Tunnel == nil || gre.Tunnel.Ttl != 0 {
		t.Fatalf(`ttl "inherit" must decode to 0: %+v`, gre.Tunnel)
	}
	if gre.Tunnel.IKey == nil || *gre.Tunnel.IKey != 7 {
		t.Fatalf("ikey = %v, want 7", gre.Tunnel.IKey)
	}
	if !gre.Tunnel.HasInputChecksum || gre.Tunnel.HasOutputChecksum {
		t.Fatalf("checksum flags decoded wrongly: %+v", gre.Tunnel)
	}
	if !gre.Tunnel.HasOutputSequence || gre.Tunnel.HasInputSequence {
		t.Fatalf("sequence flags decoded wrongly: %+v", gre.Tunnel)
	}
	if gre.Tunnel.IsPathMtuDiscovery {
		t.Fatal("pmtudisc false must decode as disabled")
	}

	if !byName["lo"].IsLoopback() || byName["lo"].IsPhysical() {
		t.Fatal("the loopback interface was classified wrongly")
	}
	if !byName["eth0"].IsPhysical() {
		t.Fatal("a plain NIC must be classified as physical")
	}
	if !byName["br0"].IsBridge() || byName["br0"].IsPhysical() {
		t.Fatal("a bridge was classified wrongly")
	}
	if !byName["gre-b-1"].IsTunnel() {
		t.Fatal("a GRE interface must be classified as a tunnel")
	}
}

func TestParseAddressesAndRoutes(t *testing.T) {
	const addrJSON = `[{"ifname":"gre-a-1","addr_info":[
	  {"family":"inet","local":"172.17.1.1","address":"172.17.1.2","prefixlen":30,"scope":"global"},
	  {"family":"inet6","local":"fe80::1","prefixlen":64,"scope":"link"}]}]`
	byName, err := parseAddresses([]byte(addrJSON))
	if err != nil {
		t.Fatalf("parsing addresses failed: %v", err)
	}
	addrs := byName["gre-a-1"]
	if len(addrs) != 2 {
		t.Fatalf("parsed %d addresses, want 2", len(addrs))
	}
	if addrs[0].Address != "172.17.1.1" || addrs[0].PrefixLength != 30 || addrs[0].Peer != "172.17.1.2" {
		t.Fatalf("point-to-point address decoded wrongly: %+v", addrs[0])
	}
	if addrs[1].Family != FamilyIPv6 {
		t.Fatalf("family = %q, want ipv6", addrs[1].Family)
	}

	const routeJSON = `[{"dst":"default","gateway":"203.0.113.1","dev":"eth0","protocol":"static","metric":100},
	  {"dst":"172.17.1.0/30","dev":"gre-a-1","protocol":"kernel","prefsrc":"172.17.1.1"}]`
	routes, err := parseRoutes([]byte(routeJSON))
	if err != nil {
		t.Fatalf("parsing routes failed: %v", err)
	}
	if len(routes) != 2 || !routes[0].IsDefault || routes[1].IsDefault {
		t.Fatalf("routes decoded wrongly: %+v", routes)
	}
	if devices := DefaultRouteDevices(routes); !devices["eth0"] || len(devices) != 1 {
		t.Fatalf("default route devices = %v", devices)
	}
}

func TestFakeModelsKernelBehaviour(t *testing.T) {
	ctx := context.Background()
	f := NewFakeWithHost()

	spec := TunnelSpec{
		Name: "gre-a-1", Kind: KindGRE, Local: "203.0.113.10", Remote: "198.51.100.20",
		Ttl: 255, Mtu: 1472, IKey: u32(2749365187), OKey: u32(2749365187),
	}
	if err := f.Create(ctx, spec); err != nil {
		t.Fatalf("create failed: %v", err)
	}

	created, err := f.Get(ctx, "gre-a-1")
	if err != nil {
		t.Fatalf("get failed: %v", err)
	}
	if created.IsUp {
		t.Fatal("a freshly created tunnel must be down until it is brought up")
	}

	if err := f.AddAddress(ctx, "gre-a-1", Address{Address: "172.17.1.1", PrefixLength: 30, Family: FamilyIPv4}); err != nil {
		t.Fatalf("adding an address failed: %v", err)
	}
	if err := f.SetUp(ctx, "gre-a-1"); err != nil {
		t.Fatalf("bringing the tunnel up failed: %v", err)
	}

	up, _ := f.Get(ctx, "gre-a-1")
	if !up.IsUp || !up.IsLowerUp {
		t.Fatal("UP and LOWER_UP must be set after bringing the tunnel up")
	}
	if up.OperState != "UNKNOWN" {
		t.Fatalf("operational state = %q; a healthy GRE tunnel reports UNKNOWN", up.OperState)
	}
	if !up.HasAddress(Address{Address: "172.17.1.1", PrefixLength: 30}) {
		t.Fatal("the address was not recorded")
	}

	// Creating the same interface twice must be refused, and deleting one that
	// is already gone must not be.
	if err := f.Create(ctx, spec); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate create error = %v, want ErrExists", err)
	}
	if err := f.Delete(ctx, "gre-a-1"); err != nil {
		t.Fatalf("delete failed: %v", err)
	}
	if err := f.Delete(ctx, "gre-a-1"); err != nil {
		t.Fatalf("deleting an absent interface must succeed, got %v", err)
	}
	if _, err := f.Get(ctx, "gre-a-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get after delete = %v, want ErrNotFound", err)
	}
}

func TestFakePublishesEvents(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	f := NewFake()
	events, err := f.Subscribe(ctx)
	if err != nil {
		t.Fatalf("subscribe failed: %v", err)
	}
	if err := f.Create(ctx, TunnelSpec{Name: "gre-a-1", Kind: KindGRE}); err != nil {
		t.Fatalf("create failed: %v", err)
	}
	ev := <-events
	if ev.Kind != EventAdded || ev.Link.Name != "gre-a-1" {
		t.Fatalf("event = %+v", ev)
	}
}

func TestFallbackRetriesOnUnsupported(t *testing.T) {
	ctx := context.Background()
	primary := NewFake()
	primary.UnsupportedKinds[KindIP6GRE] = true
	secondary := NewFake()

	fb := NewFallback(primary, secondary)
	spec := TunnelSpec{Name: "gre6-a-1", Kind: KindIP6GRE, Local: "2001:db8::1", Remote: "2001:db8::2"}
	if err := fb.Create(ctx, spec); err != nil {
		t.Fatalf("the fallback did not serve an unsupported type: %v", err)
	}
	if _, err := secondary.Get(ctx, "gre6-a-1"); err != nil {
		t.Fatalf("the secondary manager did not create the tunnel: %v", err)
	}
	if _, err := primary.Get(ctx, "gre6-a-1"); !errors.Is(err, ErrNotFound) {
		t.Fatal("the primary manager must not have created the tunnel")
	}

	// A plain failure is not retried: only "this manager cannot do that" is.
	primary.FailOn["create gre-a-2"] = errors.New("kernel said no")
	if err := fb.Create(ctx, TunnelSpec{Name: "gre-a-2", Kind: KindGRE}); err == nil {
		t.Fatal("a real failure must not be retried into a success")
	}
	if _, err := secondary.Get(ctx, "gre-a-2"); !errors.Is(err, ErrNotFound) {
		t.Fatal("a real failure must not fall through to the secondary manager")
	}
}

func TestFallbackForcedUsesTheSecondary(t *testing.T) {
	ctx := context.Background()
	primary, secondary := NewFake(), NewFake()
	fb := NewFallback(primary, secondary)
	fb.Forced = true

	if fb.Name() != ManagerFake {
		t.Fatalf("name = %q", fb.Name())
	}
	if err := fb.Create(ctx, TunnelSpec{Name: "gre-a-1", Kind: KindGRE}); err != nil {
		t.Fatalf("create failed: %v", err)
	}
	if _, err := secondary.Get(ctx, "gre-a-1"); err != nil {
		t.Fatalf("the forced manager was not used: %v", err)
	}
}

func TestFallbackCreateRejectsAnExplicitlyUnsupportedKindBeforeMutation(t *testing.T) {
	primary := NewFake()
	primary.UnsupportedKinds[KindERSPAN] = true
	runner := exec.NewFakeRunner()
	runner.Handler = func(argv []string) (exec.Result, error) {
		if len(argv) == 4 && argv[1] == "link" && argv[2] == "help" {
			return exec.Result{Stderr: "Error: Unknown device type"}, errors.New("exit 255")
		}
		t.Fatalf("unexpected mutating command after unsupported probe: %v", argv)
		return exec.Result{}, nil
	}
	fallback := NewFallback(primary, NewIPCommand("/sbin/ip", runner))
	err := fallback.Create(context.Background(), TunnelSpec{Name: "erspan-a-1", Kind: KindERSPAN})
	if !errors.Is(err, ErrTunnelTypeUnsupported) {
		t.Fatalf("Create() error = %v, want ErrTunnelTypeUnsupported", err)
	}
	if got := len(runner.Calls()); got != 1 {
		t.Fatalf("ran %d ip commands, want only the read-only capability probe", got)
	}
}

func TestFallbackCreateTriesAnUnknownTypeProbe(t *testing.T) {
	primary := NewFake()
	primary.UnsupportedKinds[KindERSPAN] = true
	runner := exec.NewFakeRunner()
	runner.Handler = func(argv []string) (exec.Result, error) {
		if len(argv) == 4 && argv[1] == "link" && argv[2] == "help" {
			return exec.Result{Stdout: "unrecognized help format"}, nil
		}
		if len(argv) > 4 && argv[1] == "link" && argv[2] == "add" {
			return exec.Result{}, nil
		}
		t.Fatalf("unexpected command: %v", argv)
		return exec.Result{}, nil
	}
	fallback := NewFallback(primary, NewIPCommand("/sbin/ip", runner))
	if err := fallback.Create(context.Background(), TunnelSpec{Name: "erspan-a-1", Kind: KindERSPAN}); err != nil {
		t.Fatalf("Create() should try the backend when support is unknown: %v", err)
	}
	if got := len(runner.Calls()); got != 2 {
		t.Fatalf("ran %d ip commands, want probe and create", got)
	}
}

func TestIPCommandParsesThroughTheRunner(t *testing.T) {
	runner := exec.NewFakeRunner()
	runner.Responses["/sbin/ip -j -d -s link show"] = exec.Result{Stdout: verifiedLinkJSON}
	runner.Responses["/sbin/ip -j addr show"] = exec.Result{
		Stdout: `[{"ifname":"gre-a-42","addr_info":[{"family":"inet","local":"172.17.42.1","address":"172.17.42.1","prefixlen":30,"scope":"global"}]}]`,
	}

	m := NewIPCommand("/sbin/ip", runner)
	links, err := m.List(context.Background())
	if err != nil {
		t.Fatalf("list failed: %v", err)
	}
	if len(links) != 1 || links[0].Name != "gre-a-42" {
		t.Fatalf("links = %+v", links)
	}
	if len(links[0].Addresses) != 1 || links[0].Addresses[0].Address != "172.17.42.1" {
		t.Fatalf("addresses = %+v", links[0].Addresses)
	}
	if links[0].Addresses[0].Peer != "" {
		t.Fatal("an ordinary assignment must not report a peer")
	}
}

func TestIPCommandTreatsAMissingDeviceAsDeleted(t *testing.T) {
	runner := exec.NewFakeRunner()
	runner.Responses["/sbin/ip link del gre-gone"] = exec.Result{
		ExitCode: 1, Stderr: `Cannot find device "gre-gone"`,
	}
	runner.Errors["/sbin/ip link del gre-gone"] = errors.New("ip exited 1")

	m := NewIPCommand("/sbin/ip", runner)
	if err := m.Delete(context.Background(), "gre-gone"); err != nil {
		t.Fatalf("deleting an absent device must succeed, got %v", err)
	}
}

func TestIPCommandWithoutABinaryIsUnsupported(t *testing.T) {
	m := NewIPCommand("", exec.NewFakeRunner())
	if _, err := m.List(context.Background()); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("error = %v, want ErrUnsupported", err)
	}
	if caps := m.Capabilities(); caps.Available {
		t.Fatal("a manager with no binary must report itself unavailable")
	}
}

func TestSelectPrefersTheFakeInDevelopmentMode(t *testing.T) {
	if got := Select(Options{DevMode: true, IPBin: "/sbin/ip"}).Name(); got != ManagerFake {
		t.Fatalf("development mode selected %q, want the fake", got)
	}
}

func TestMergeCapabilitiesAttributesEachType(t *testing.T) {
	primary := NewFake()
	primary.UnsupportedKinds[KindIP6GRE] = true
	primary.UnsupportedKinds[KindIP6GRETAP] = true
	secondary := NewIPCommand("/sbin/ip", exec.NewFakeRunner())

	merged := MergeCapabilities(primary, secondary)
	if !merged[KindGRE].Supported || merged[KindGRE].Manager != ManagerFake {
		t.Fatalf("GRE support = %+v", merged[KindGRE])
	}
	if !merged[KindIP6GRE].Supported || merged[KindIP6GRE].Manager != ManagerIP {
		t.Fatalf("IP6GRE must fall to the ip command: %+v", merged[KindIP6GRE])
	}
}
