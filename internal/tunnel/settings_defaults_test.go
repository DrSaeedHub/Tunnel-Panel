package tunnel

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/drs/gre-panel/internal/model"
	"github.com/drs/gre-panel/internal/validate"
)

// These tests cover the tunnel.* settings that ApplyDefaults and RenderName
// read. They are the same guard as settings_behaviour_test.go in this package:
// the coarse check in internal/api proves a key is named somewhere, and these
// prove the value is honoured.
//
// The class of defect they catch is specific to this group. Every one of these
// keys is ALSO read by TunnelFormDialog.tsx, which prefills the create form from
// the same settings. That makes the Go side easy to break invisibly: the form
// keeps showing the operator's configured default, so a manual click-through
// looks right, while any request that does not come from that form — the API,
// a script, a paired panel — silently gets a hardcoded value instead.
//
// Each assertion uses two distinct non-default values, because a consumer frozen
// at any single constant has to fail one of them.

// defaulted runs ApplyDefaults over a request that names nothing but its
// endpoints, which is the only case a default applies to.
func (h *harness) defaulted(t *testing.T) validate.TunnelInput {
	t.Helper()
	in := request().TunnelInput
	if err := h.service.ApplyDefaults(context.Background(), &in); err != nil {
		t.Fatalf("applying defaults failed: %v", err)
	}
	return in
}

func TestTheDefaultTunnelTypeFollowsTheSetting(t *testing.T) {
	h := newHarness(t)

	for _, want := range []int64{model.TunnelTypeGRETAP, model.TunnelTypeGRE} {
		h.setSetting(t, "tunnel.default_type", want)
		if got := h.defaulted(t).TunnelTypeID; got != want {
			t.Fatalf("a request naming no tunnel type got type %d, want the configured %d", got, want)
		}
	}
}

func TestTheDefaultPersistenceFollowsTheSetting(t *testing.T) {
	h := newHarness(t)

	for _, want := range []int64{model.PersistenceTypeRuntime, model.PersistenceTypeNetworkd} {
		h.setSetting(t, "tunnel.default_persistence", want)
		if got := h.defaulted(t).PersistenceTypeID; got != want {
			t.Fatalf("a request naming no persistence got %d, want the configured %d", got, want)
		}
	}
}

func TestTheDefaultMtuFollowsTheSetting(t *testing.T) {
	h := newHarness(t)

	for _, want := range []int64{1400, 9000} {
		h.setSetting(t, "tunnel.default_mtu", want)
		if got := h.defaulted(t).Mtu; got != want {
			t.Fatalf("a request naming no MTU got %d, want the configured %d", got, want)
		}
	}
}

func TestTheDefaultTtlFollowsTheSetting(t *testing.T) {
	h := newHarness(t)

	// 0 is meaningful here — it means inherit from the inner packet — but it is
	// also what ApplyDefaults treats as "unset", so it cannot be distinguished
	// at this layer and is not asserted.
	for _, want := range []int64{64, 128} {
		h.setSetting(t, "tunnel.default_ttl", want)
		if got := h.defaulted(t).Ttl; got != want {
			t.Fatalf("a request naming no TTL got %d, want the configured %d", got, want)
		}
	}
}

func TestTheDefaultTosFollowsTheSetting(t *testing.T) {
	h := newHarness(t)

	for _, want := range []string{"0x10", "inherit"} {
		h.setSetting(t, "tunnel.default_tos", want)
		if got := h.defaulted(t).Tos; got != want {
			t.Fatalf("a request naming no type of service got %q, want the configured %q", got, want)
		}
	}
}

// New GRE keys are generated per tunnel, never from a shared default.
func TestNewTunnelGetsAFreshRandomKey(t *testing.T) {
	h := newHarness(t)

	first := h.defaulted(t)
	second := h.defaulted(t)
	for _, in := range []validate.TunnelInput{first, second} {
		if in.IKey == nil || in.OKey == nil {
			t.Fatalf("a new GRE tunnel got no key: ikey=%v okey=%v", in.IKey, in.OKey)
		}
		if *in.IKey == 0 || *in.IKey > validate.MaxGreKey || *in.IKey != *in.OKey {
			t.Fatalf("generated keys = (%v, %v), want one nonzero 32-bit key in both directions",
				*in.IKey, *in.OKey)
		}
	}
	if *first.IKey == *second.IKey {
		t.Fatal("two new GRE tunnels received the same key")
	}
}

func TestNewTunnelKeyAvoidsSavedTunnelKeys(t *testing.T) {
	h := newHarness(t)
	created := h.mustCreate(t, request())
	next := h.defaulted(t)
	if next.IKey == nil || next.OKey == nil {
		t.Fatalf("the next new tunnel got no GRE key: ikey=%v okey=%v", next.IKey, next.OKey)
	}
	if *next.IKey == *created.Tunnel.IKey || *next.OKey == *created.Tunnel.OKey {
		t.Fatalf("new tunnel reused an assigned key: existing (%v, %v), next (%v, %v)",
			created.Tunnel.IKey, created.Tunnel.OKey, next.IKey, next.OKey)
	}
}

func TestConcurrentTunnelCreatesGetDifferentKeys(t *testing.T) {
	h := newHarness(t)
	const count = 12
	type outcome struct {
		result Result
		err    error
	}
	results := make(chan outcome, count)
	var wg sync.WaitGroup
	for i := range count {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			req := request()
			req.InterfaceName = fmt.Sprintf("gre-a-%d", i+1)
			req.RemoteEndpoint = fmt.Sprintf("198.51.100.%d", 30+i)
			req.Addresses = []validate.AddressInput{{
				Address: fmt.Sprintf("172.17.%d.1", 20+i), PrefixLength: 30,
				PeerAddress: fmt.Sprintf("172.17.%d.2", 20+i), IsPrimary: true,
			}}
			result, err := h.service.Create(context.Background(), req)
			results <- outcome{result: result, err: err}
		}(i)
	}
	wg.Wait()
	close(results)

	keys := make(map[int64]bool, count)
	for out := range results {
		if out.err != nil {
			t.Errorf("concurrent tunnel creation failed: %v", out.err)
			continue
		}
		if out.result.Tunnel.IKey == nil || out.result.Tunnel.OKey == nil {
			t.Errorf("a concurrent tunnel has no keys: (%v, %v)",
				out.result.Tunnel.IKey, out.result.Tunnel.OKey)
			continue
		}
		key := *out.result.Tunnel.IKey
		if key != *out.result.Tunnel.OKey {
			t.Errorf("a concurrent tunnel has asymmetric generated keys: (%d, %d)",
				key, *out.result.Tunnel.OKey)
		}
		if keys[key] {
			t.Errorf("two concurrent tunnels received key %d", key)
		}
		keys[key] = true
	}
}

func TestEveryKeyedTunnelTypeGetsAValidRandomKey(t *testing.T) {
	h := newHarness(t)
	for _, tc := range []struct {
		kind   int64
		maxKey int64
		ipv6   bool
	}{
		{model.TunnelTypeGRE, validate.MaxGreKey, false},
		{model.TunnelTypeGRETAP, validate.MaxGreKey, false},
		{model.TunnelTypeIP6GRE, validate.MaxGreKey, true},
		{model.TunnelTypeIP6GRETAP, validate.MaxGreKey, true},
		{model.TunnelTypeERSPAN, validate.MaxErspanKey, false},
	} {
		in := request().TunnelInput
		in.TunnelTypeID = tc.kind
		if tc.ipv6 {
			in.LocalEndpoint = "2001:db8::1"
			in.RemoteEndpoint = "2001:db8::2"
		}
		if err := h.service.ApplyDefaults(context.Background(), &in); err != nil {
			t.Fatalf("applying defaults to keyed type %d failed: %v", tc.kind, err)
		}
		if in.IKey == nil || in.OKey == nil || *in.IKey < 1 || *in.IKey > tc.maxKey {
			t.Errorf("type %d keys = (%v, %v), want one key in 1..%d", tc.kind, in.IKey, in.OKey, tc.maxKey)
			continue
		}
		if *in.IKey != *in.OKey {
			t.Errorf("type %d keys differ: ikey=%d okey=%d", tc.kind, *in.IKey, *in.OKey)
		}
	}

	h.setSetting(t, "tunnel.default_type", model.TunnelTypeERSPAN)
	in := h.defaulted(t)
	if in.IKey == nil || in.OKey == nil || *in.IKey < 1 || *in.IKey > validate.MaxErspanKey {
		t.Fatalf("the configured ERSPAN default got keys (%v, %v), want one key in 1..%d",
			in.IKey, in.OKey, validate.MaxErspanKey)
	}
}

func TestTunnelKindsWithoutGreKeysDoNotGetOne(t *testing.T) {
	h := newHarness(t)
	for _, kind := range []int64{model.TunnelTypeIPIP, model.TunnelTypeSIT, model.TunnelTypeBareUDP} {
		in := request().TunnelInput
		in.TunnelTypeID = kind
		if kind == model.TunnelTypeBareUDP {
			port := int64(4789)
			in.BareUDPPort = &port
			in.BareUDPEtherType = "0x0800"
		}
		if err := h.service.ApplyDefaults(context.Background(), &in); err != nil {
			t.Fatalf("applying defaults to type %d failed: %v", kind, err)
		}
		if in.IKey != nil || in.OKey != nil {
			t.Errorf("type %d received GRE keys (%v, %v)", kind, in.IKey, in.OKey)
		}
	}
}

// The template decides the generated interface name, so the name is where it is
// observable. It is rendered rather than pattern-matched: {number} depends on
// the allocation, so only the fixed text and the shape are asserted.
func TestTheNamingTemplateFollowsTheSetting(t *testing.T) {
	h := newHarness(t)

	for _, tc := range []struct {
		template string
		prefix   string
	}{
		{"tun-{side}-{number}", "tun-a-"},
		{"link{number}{side}", "link"},
	} {
		h.setSetting(t, "tunnel.naming_template", tc.template)

		name := h.defaulted(t).InterfaceName
		if !strings.HasPrefix(name, tc.prefix) {
			t.Fatalf("the template %q generated the name %q, want it to start with %q",
				tc.template, name, tc.prefix)
		}
		if err := validate.InterfaceName(name); err != nil {
			t.Fatalf("the template %q generated %q, which is not a usable interface name: %v",
				tc.template, name, err)
		}
	}
}

// The side labels are what {side} renders to. A and B are simply the two ends of
// one tunnel, and an operator who calls them something else has to see that
// everywhere the name is built.
func TestTheSideLabelsFollowTheSetting(t *testing.T) {
	h := newHarness(t)
	h.setSetting(t, "tunnel.naming_template", "gre-{side}-{number}")

	for _, tc := range []struct {
		labels map[string]any
		prefix string
	}{
		{map[string]any{"a": "left", "b": "right"}, "gre-left-"},
		{map[string]any{"a": "one", "b": "two"}, "gre-one-"},
	} {
		h.setSetting(t, "tunnel.side_labels", tc.labels)

		// The request is side A, so the "a" label is the one that renders.
		if name := h.defaulted(t).InterfaceName; !strings.HasPrefix(name, tc.prefix) {
			t.Fatalf("with labels %v the generated name is %q, want it to start with %q",
				tc.labels, name, tc.prefix)
		}
	}
}
