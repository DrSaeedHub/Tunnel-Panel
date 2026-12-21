package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/sageparadax/Tunnel-Panel/internal/address"
	"github.com/sageparadax/Tunnel-Panel/internal/link"
	"github.com/sageparadax/Tunnel-Panel/internal/model"
)

// TestHealthWorseStatus covers the ranking the overall status is built from and
// A3-016: the comparison runs once per component on every health request, so it
// must not allocate.
func TestHealthWorseStatus(t *testing.T) {
	cases := [][3]string{
		{StatusOK, StatusOK, StatusOK},
		{StatusOK, StatusDegraded, StatusDegraded},
		{StatusDegraded, StatusOK, StatusDegraded},
		{StatusDegraded, StatusError, StatusError},
		{StatusError, StatusDegraded, StatusError},
		{StatusUnknown, StatusDegraded, StatusDegraded},
		{StatusDegraded, StatusUnknown, StatusDegraded},
		{StatusUnknown, StatusError, StatusError},
		{StatusUnknown, StatusOK, StatusUnknown},
		{"", StatusOK, StatusOK},
		{StatusOK, "", StatusOK},
	}
	for _, c := range cases {
		if got := worseStatus(c[0], c[1]); got != c[2] {
			t.Errorf("worseStatus(%q, %q) = %q, want %q", c[0], c[1], got, c[2])
		}
	}
	if allocs := testing.AllocsPerRun(200, func() { worseStatus(StatusOK, StatusDegraded) }); allocs > 0 {
		t.Errorf("worseStatus allocates %v times per call, want 0", allocs)
	}
}

// TestHealthSnapshotBoundsHangingChecks covers A3-010: the registry promises
// every check a short deadline, so a check that waits on its context cannot
// hold a snapshot open indefinitely even when the caller passes none.
func TestHealthSnapshotBoundsHangingChecks(t *testing.T) {
	old := healthCheckTimeout
	healthCheckTimeout = 50 * time.Millisecond
	defer func() { healthCheckTimeout = old }()

	h := NewHealthRegistry()
	h.Register("hangs", func(ctx context.Context) ComponentHealth {
		<-ctx.Done()
		return ComponentHealth{Status: StatusError}
	})

	done := make(chan string, 1)
	go func() {
		overall, _ := h.Snapshot(context.Background())
		done <- overall
	}()
	select {
	case overall := <-done:
		if overall != StatusError {
			t.Errorf("Snapshot = %q, want %q", overall, StatusError)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Snapshot did not return while a check hangs on its context")
	}
}

// TestHealthPublicBodyOmitsWebPathPortAndKernelRelease covers A3-017: the
// health endpoint answers any origin, so its public body may not carry the
// panel's web_path, its ports, or the host's kernel release.
func TestHealthPublicBodyOmitsWebPathPortAndKernelRelease(t *testing.T) {
	h := newHarnessWith(t, testWebPath, func(d *Deps) {
		d.AddressFallback = &address.Fallback{
			Wanted: 9999, Serving: d.Config.BindPort, Reason: "listen tcp 0.0.0.0:9999: bind: secret-detail-xyz", At: model.NowUTC(),
		}
	})
	c, api := session(t, h)

	resp, body := c.request(http.MethodGet, api+"/system/health", nil)
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("GET /system/health = %d\nbody: %s", resp.StatusCode, body)
	}
	if strings.Contains(string(body), testWebPath) {
		t.Errorf("the public health body exposes web_path %q", testWebPath)
	}

	var health healthResponse
	if err := json.Unmarshal(body, &health); err != nil {
		t.Fatalf("decoding health: %v", err)
	}
	for _, component := range health.Components {
		switch component.Name {
		case ComponentListenAddress:
			for _, key := range []string{"port", "web_path", "configured_port"} {
				if _, present := component.Data[key]; present {
					t.Errorf("the listen_address component still reports %q in the public body", key)
				}
			}
			if strings.Contains(component.Detail, "9999") {
				t.Errorf("the listen_address detail exposes the port numbers: %q", component.Detail)
			}
		case ComponentKernelModule:
			if _, present := component.Data["kernel_release"]; present {
				t.Error("the kernel_module component still reports kernel_release in the public body")
			}
		}
	}
}

// TestHealthProbeCacheTTL covers A3-018: one unauthenticated health request
// runs two checks that each want a link probe, so the probe is memoized for a
// few seconds instead of run twice per request.
func TestHealthProbeCacheTTL(t *testing.T) {
	calls := 0
	c := probeCache{
		ttl:   time.Hour,
		fetch: func() link.Availability { calls++; return link.Availability{} },
	}
	c.get()
	c.get()
	if calls != 1 {
		t.Fatalf("probe ran %d times within the TTL, want 1", calls)
	}
	c.ttl = time.Nanosecond
	time.Sleep(2 * time.Millisecond)
	c.get()
	if calls != 2 {
		t.Fatalf("probe ran %d times after the TTL expired, want 2", calls)
	}
}
