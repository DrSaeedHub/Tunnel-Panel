package route

import (
	"context"

	"github.com/sageparadax/Tunnel-Panel/internal/rules"
)

// MissingRulesForBackend is MissingRulesIn for a backend that may not carry
// IPv6. When the backend cannot carry IPv6, an IPv6-only rule contributes no
// expectations, because nothing about it was asked of a kernel that cannot
// serve it.
func MissingRulesForBackend(ctx context.Context, spec rules.RouteSpec, live rules.Live, ipv6 bool) []MissingRule {
	return missingRulesIn(ctx, spec, live, ipv6)
}
