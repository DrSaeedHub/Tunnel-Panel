package settings

import (
	"context"
	"net"
	"net/url"
	"strings"

	"github.com/sageparadax/Tunnel-Panel/internal/i18n"
)

// SSRF protection for the Telegram API base URL.
//
// The base URL is operator-supplied and the panel dials it, so without a check
// it is a server-side request forgery primitive: an operator (or anyone who can
// reach the settings endpoint) could point it at 127.0.0.1, a link-local
// metadata service, or another host on the panel's own network and have the
// panel speak to it. Two layers are used:
//
//   - ValidateAPIBaseSyntax rejects anything that is not an https URL naming a
//     public host, and is what the setting's own validator runs. It does no DNS,
//     so it stays correct offline and at load time.
//   - ValidateAPIBase additionally resolves the host and refuses a private or
//     reserved answer. The Telegram notifier runs it immediately before every
//     send, and dials through a guard that re-checks the address it actually
//     connects to, so a name that resolves to a public address at check time and
//     a private one at dial time (DNS rebinding) is still refused.
//
// lookupIP is indirected so a test can resolve a name to a chosen address
// without touching the network.
var lookupIP = net.LookupIP

// IsPublicIP reports whether ip is a globally routable unicast address. Loopback,
// private, link-local, multicast, unspecified and the other special-use ranges
// are all refused.
func IsPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() ||
		ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil {
		// Carrier-grade NAT (100.64.0.0/10) is not "private" to the standard
		// library but is not reachable on the internet either.
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return false
		}
		// Benchmarking range (198.18.0.0/15).
		if ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19) {
			return false
		}
	}
	return true
}

// ValidateAPIBaseSyntax checks the shape of an API base URL without resolving it:
// it must be an https URL with a host, no credentials, and port 443 or none. It
// returns the normalized form (scheme://host[:port] plus a path with no trailing
// slash). It is the setting's own validator, so it must not need the network.
func ValidateAPIBaseSyntax(ctx context.Context, raw string) (string, error) {
	normalized, _, err := parseAPIBase(ctx, raw)
	return normalized, err
}

// ValidateAPIBase is ValidateAPIBaseSyntax plus a DNS resolution that refuses a
// host resolving to any non-public address. It is what the notifier runs before
// each send.
func ValidateAPIBase(ctx context.Context, raw string) (string, error) {
	normalized, host, err := parseAPIBase(ctx, raw)
	if err != nil {
		return "", err
	}
	ips, err := lookupIP(host)
	if err != nil || len(ips) == 0 {
		return "", i18n.Errorf(ctx, "could not resolve the API base host %q", host)
	}
	for _, ip := range ips {
		if !IsPublicIP(ip) {
			return "", i18n.Errorf(ctx,
				"the API base host %q resolves to a private or reserved address; only a public host may be used",
				host)
		}
	}
	return normalized, nil
}

// parseAPIBase does the syntactic work shared by both validators and returns the
// normalized URL and the bare host.
func parseAPIBase(ctx context.Context, raw string) (normalized, host string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", i18n.Errorf(ctx, "must not be empty")
	}
	u, parseErr := url.Parse(s)
	if parseErr != nil || u.Scheme == "" || u.Host == "" {
		return "", "", i18n.Errorf(ctx, "must be a URL such as https://api.telegram.org")
	}
	if u.Scheme != "https" {
		return "", "", i18n.Errorf(ctx, "the scheme must be https")
	}
	if u.User != nil {
		return "", "", i18n.Errorf(ctx, "must not contain a user name or password")
	}
	host = u.Hostname()
	if host == "" {
		return "", "", i18n.Errorf(ctx, "must name a host")
	}
	port := u.Port()
	if port != "" && port != "443" {
		return "", "", i18n.Errorf(ctx, "the port must be 443 or omitted")
	}

	out := "https://" + host
	if port != "" {
		out += ":" + port
	}
	out += strings.TrimSuffix(u.Path, "/")
	return out, host, nil
}
