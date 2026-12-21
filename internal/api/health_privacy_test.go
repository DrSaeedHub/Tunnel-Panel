package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/sageparadax/Tunnel-Panel/internal/address"
	"github.com/sageparadax/Tunnel-Panel/internal/model"
)

// TestHealthDoesNotExposeDatabasePathOrBindError covers CR-047: the health
// endpoint answers any origin, so its public body may not carry internal paths
// or the kernel's bind error.
func TestHealthDoesNotExposeDatabasePathOrBindError(t *testing.T) {
	const secretReason = "listen tcp 0.0.0.0:9999: bind: secret-detail-xyz"
	h := newHarnessWith(t, testWebPath, func(d *Deps) {
		d.AddressFallback = &address.Fallback{
			Wanted: 9999, Serving: d.Config.BindPort, Reason: secretReason, At: model.NowUTC(),
		}
		d.UnderSystemd = true
	})
	c, api := session(t, h)

	resp, body := c.request(http.MethodGet, api+"/system/health", nil)
	// Windows has no netlink, so the overall status is 503 there. The body is
	// still the public surface this test is about.
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("GET /system/health = %d\nbody: %s", resp.StatusCode, body)
	}
	if strings.Contains(string(body), h.cfg.DBPath) {
		t.Errorf("the public health body exposes the database path %q", h.cfg.DBPath)
	}
	if strings.Contains(string(body), "secret-detail-xyz") {
		t.Error("the public health body exposes the raw bind error")
	}

	var health healthResponse
	if err := json.Unmarshal(body, &health); err != nil {
		t.Fatalf("decoding health: %v", err)
	}
	for _, component := range health.Components {
		switch component.Name {
		case ComponentDatabase:
			if _, present := component.Data["path"]; present {
				t.Error("the database component still reports its path in the public body")
			}
		case ComponentListenAddress:
			if _, present := component.Data["bind_error"]; present {
				t.Error("the listen_address component still reports bind_error in the public body")
			}
		}
	}
}
