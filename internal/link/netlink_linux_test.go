//go:build linux

package link

import (
	"context"
	"errors"
	"testing"
)

// unsupported is a pure gate: it decides whether the netlink path can express
// a specification, so it can be exercised without touching the kernel.
func TestNetlinkUnsupportedAllowsIPIPAndSIT(t *testing.T) {
	ctx := context.Background()
	plain := TunnelSpec{Kind: KindIPIP, Local: "203.0.113.10", Remote: "198.51.100.20",
		Ttl: 64, Tos: "inherit"}
	if err := unsupported(ctx, plain); err != nil {
		t.Fatalf("plain IPIP must be supported by netlink: %v", err)
	}
	sit := TunnelSpec{Kind: KindSIT, Local: "203.0.113.10", Remote: "198.51.100.20",
		Ttl: 255, Tos: "inherit", IsPathMtuDiscovery: true}
	if err := unsupported(ctx, sit); err != nil {
		t.Fatalf("plain SIT must be supported by netlink: %v", err)
	}
	// GRE family keeps working.
	if err := unsupported(ctx, TunnelSpec{Kind: KindGRE, Local: "203.0.113.10", Remote: "198.51.100.20"}); err != nil {
		t.Fatalf("GRE must remain supported by netlink: %v", err)
	}
}

func TestNetlinkUnsupportedRejectsIPIPAndSITAttributesTheLibraryCannotExpress(t *testing.T) {
	ctx := context.Background()
	base := TunnelSpec{Kind: KindIPIP, Local: "203.0.113.10", Remote: "198.51.100.20"}

	mark := base
	mark.FwMark = u32(1)
	if err := unsupported(ctx, mark); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("fwmark on IPIP must be unsupported: %v", err)
	}

	df := base
	df.IsIgnoreDf = true
	if err := unsupported(ctx, df); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("ignore-df on IPIP must be unsupported: %v", err)
	}

	key := base
	key.IKey = u32(7)
	if err := unsupported(ctx, key); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("key on IPIP must be unsupported: %v", err)
	}

	sitKey := TunnelSpec{Kind: KindSIT, Local: "203.0.113.10", Remote: "198.51.100.20", OKey: u32(3)}
	if err := unsupported(ctx, sitKey); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("key on SIT must be unsupported: %v", err)
	}
}

func TestNetlinkUnsupportedStillRejectsOtherKinds(t *testing.T) {
	ctx := context.Background()
	for _, kind := range []string{KindIP6GRE, KindIP6GRETAP, KindERSPAN, KindBareUDP} {
		spec := TunnelSpec{Kind: kind, Local: "203.0.113.10", Remote: "198.51.100.20"}
		if err := unsupported(ctx, spec); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("%s must be unsupported by netlink: %v", kind, err)
		}
	}
}
