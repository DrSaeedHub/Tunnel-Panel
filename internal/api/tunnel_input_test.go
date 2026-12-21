package api

import (
	"encoding/json"
	"testing"

	"github.com/sageparadax/Tunnel-Panel/internal/model"
	"github.com/sageparadax/Tunnel-Panel/internal/tunnel"
)

// TestTunnelInputOfKeepsErspanAndBareUDPFields covers CR-009: tunnelInputOf is
// the starting point of every partial PATCH. If it drops the ERSPAN/BareUDP
// parameters, changing only the MTU rewrites all seven columns to NULL.
func TestTunnelInputOfKeepsErspanAndBareUDPFields(t *testing.T) {
	version, index, hardware := int64(2), int64(7), int64(3)
	port, srcPort := int64(4556), int64(4557)
	direction, etherType := "egress", "0x88be"

	rec := tunnel.Record{Tunnel: model.Tunnel{
		TunnelID: 1, Mtu: 1400,
		ErspanVersion: &version, ErspanIndex: &index,
		ErspanDirection: &direction, ErspanHardwareID: &hardware,
		BareUDPPort: &port, BareUDPSrcPort: &srcPort, BareUDPEtherType: &etherType,
	}}

	want := tunnelInputOf(rec)
	if want.ErspanVersion == nil || *want.ErspanVersion != version ||
		want.ErspanIndex == nil || *want.ErspanIndex != index ||
		want.ErspanDirection != direction ||
		want.ErspanHardwareID == nil || *want.ErspanHardwareID != hardware ||
		want.BareUDPPort == nil || *want.BareUDPPort != port ||
		want.BareUDPSrcPort == nil || *want.BareUDPSrcPort != srcPort ||
		want.BareUDPEtherType != etherType {
		t.Fatalf("tunnelInputOf lost ERSPAN/BareUDP fields: %+v", want)
	}

	// The regression the finding describes: a PATCH that mentions only the MTU
	// must leave every one of them in place.
	var patch tunnelPatch
	if err := json.Unmarshal([]byte(`{"mtu":1500}`), &patch); err != nil {
		t.Fatalf("decoding the patch failed: %v", err)
	}
	req := patch.request(tunnelInputOf(rec), "192.0.2.1")
	if req.Mtu != 1500 {
		t.Fatalf("the patch did not change the MTU: %d", req.Mtu)
	}
	if req.ErspanVersion == nil || *req.ErspanVersion != version ||
		req.ErspanIndex == nil || *req.ErspanIndex != index ||
		req.ErspanDirection != direction ||
		req.ErspanHardwareID == nil || *req.ErspanHardwareID != hardware ||
		req.BareUDPPort == nil || *req.BareUDPPort != port ||
		req.BareUDPSrcPort == nil || *req.BareUDPSrcPort != srcPort ||
		req.BareUDPEtherType != etherType {
		t.Fatalf("a PATCH of one field cleared the rest: %+v", req.TunnelInput)
	}
}
