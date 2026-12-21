package telegram

import (
	"context"
	"fmt"
	"net"
	"net/netip"

	"github.com/sageparadax/Tunnel-Panel/internal/settings"
)

// resolver is the part of net.Resolver this package needs. It is an interface
// so a test can make a lookup block and prove the context reaches it.
type resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// systemResolver is replaced in tests.
var systemResolver resolver = net.DefaultResolver

// safeDialContext returns a dial function that refuses to connect to a private,
// loopback or otherwise non-public address. It resolves the host itself and
// dials a resolved address, so the address it checks is the address it connects
// to -- a name that resolves to a public address at validation time and a
// private one a moment later (DNS rebinding) is still refused, because the
// check and the dial share one resolution.
//
// The lookup carries a deadline, taken from the dialer's timeout. net.LookupIP
// ignored the context, so a resolver that stopped answering blocked the only
// notification worker and with it Stop.
func safeDialContext(dialer *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	lookup := systemResolver
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		lookupCtx := ctx
		if dialer.Timeout > 0 {
			var cancel context.CancelFunc
			lookupCtx, cancel = context.WithTimeout(ctx, dialer.Timeout)
			defer cancel()
		}
		addrs, err := lookup.LookupNetIP(lookupCtx, "ip", host)
		if err != nil {
			return nil, fmt.Errorf("resolving the API host: %w", err)
		}
		var lastErr error
		for _, addr := range addrs {
			ip := net.IP(addr.AsSlice())
			if !settings.IsPublicIP(ip) {
				lastErr = fmt.Errorf("refusing to connect to the private or reserved address %s", ip)
				continue
			}
			conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("the API host resolved to no public address")
		}
		return nil, lastErr
	}
}
