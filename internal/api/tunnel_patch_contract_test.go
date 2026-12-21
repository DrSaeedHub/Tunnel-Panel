package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/sageparadax/Tunnel-Panel/internal/model"
	"github.com/sageparadax/Tunnel-Panel/internal/validate"
)

// formBody is the request the tunnel form sends: every field toPatch writes,
// including the type-specific ones it always includes even when they are unset.
//
// The decoder uses DisallowUnknownFields, so a field the form sends and the API
// does not know is a 400 "unknown field" for every tunnel type — which is what
// made creating and editing any tunnel from the interface impossible.
func formBody() map[string]any {
	return map[string]any{
		"tunnel_type_id":      model.TunnelTypeGRE,
		"tunnel_side_id":      model.TunnelSideA,
		"persistence_type_id": model.PersistenceTypeRuntime,

		"local_endpoint":  "203.0.113.10",
		"remote_endpoint": "198.51.100.20",

		"ttl":  255,
		"tos":  "inherit",
		"mtu":  1472,
		"ikey": 2749365187,
		"okey": 2749365187,

		"has_input_checksum":    false,
		"has_output_checksum":   false,
		"has_input_sequence":    false,
		"has_output_sequence":   false,
		"is_path_mtu_discovery": false,
		"is_ignore_df":          false,
		"is_enabled":            true,

		// The type-specific fields, always sent by toPatch (null or empty when
		// the type does not use them).
		"erspan_version":     nil,
		"erspan_index":       nil,
		"erspan_direction":   "",
		"erspan_hardware_id": nil,
		"bareudp_port":       nil,
		"bareudp_src_port":   nil,
		"bareudp_ethertype":  "",

		"display_name": "",

		"monitor_interval_seconds":      nil,
		"monitor_timeout_seconds":       nil,
		"monitor_packet_size":           nil,
		"monitor_window_size":           nil,
		"monitor_degraded_loss_percent": nil,
		"monitor_down_loss_percent":     nil,
		"monitor_degraded_rtt_ms":       nil,
		"monitor_state_change_samples":  nil,
	}
}

// The regression for CR-001: the body the form builds must be accepted by
// create, update and preview. It is asserted as "not a 400", because an unknown
// field is the specific refusal this contract protects against, and each
// endpoint is then checked for its own success status.
func TestTheTunnelFormBodyIsAcceptedByCreateUpdateAndPreview(t *testing.T) {
	h := newHarness(t, testWebPath)
	c, api := session(t, h)

	resp, body := c.request(http.MethodPost, api+"/tunnels/preview", formBody())
	if resp.StatusCode == http.StatusBadRequest {
		t.Fatalf("POST /tunnels/preview rejected the form body with 400 (unknown field):\n%s", body)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /tunnels/preview = %d, want 200\nbody: %s", resp.StatusCode, body)
	}

	// The preview is run first: it changes nothing, so the create that follows
	// does not collide with a tunnel the preview would otherwise have left.
	resp, body = c.request(http.MethodPost, api+"/tunnels", formBody())
	if resp.StatusCode == http.StatusBadRequest {
		t.Fatalf("POST /tunnels rejected the form body with 400 (unknown field):\n%s", body)
	}
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /tunnels = %d, want 201\nbody: %s", resp.StatusCode, body)
	}

	var created map[string]any
	if err := json.Unmarshal(body, &created); err != nil {
		t.Fatalf("decoding the create response failed: %v\nbody: %s", err, body)
	}
	id := tunnelID(t, created)

	resp, body = c.request(http.MethodPatch, api+"/tunnels/"+id, formBody())
	if resp.StatusCode == http.StatusBadRequest {
		t.Fatalf("PATCH /tunnels/%s rejected the form body with 400 (unknown field):\n%s", id, body)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PATCH /tunnels/%s = %d, want 200\nbody: %s", id, resp.StatusCode, body)
	}
}

// ERSPAN is a GRE variant and carries the same key, so a key in the request
// must be preserved rather than cleared; verification compares it against the
// kernel value like any GRE key.
func TestCreatingErspanWithKeysSucceeds(t *testing.T) {
	h := newHarness(t, testWebPath)
	c, api := session(t, h)

	body := formBody()
	body["tunnel_type_id"] = model.TunnelTypeERSPAN
	body["interface_name"] = "erspan-a-1"
	body["erspan_version"] = 2
	body["erspan_direction"] = "egress"
	body["erspan_hardware_id"] = 3
	body["ikey"] = 42
	body["okey"] = 42

	resp, raw := c.request(http.MethodPost, api+"/tunnels", body)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST an ERSPAN tunnel with keys = %d, want 201\nbody: %s", resp.StatusCode, raw)
	}

	var created map[string]any
	if err := json.Unmarshal(raw, &created); err != nil {
		t.Fatalf("decoding the create response failed: %v\nbody: %s", err, raw)
	}
	if verification, ok := created["verification"].(map[string]any); !ok || verification["ok"] != true {
		t.Fatalf("ERSPAN verification did not pass: %+v", created["verification"])
	}
	tunnel, ok := created["tunnel"].(map[string]any)
	if !ok {
		t.Fatalf("the response carries no tunnel: %+v", created)
	}
	if tunnel["ikey"] != float64(42) || tunnel["okey"] != float64(42) {
		t.Fatalf("ERSPAN lost the keys it carries: ikey=%v okey=%v", tunnel["ikey"], tunnel["okey"])
	}
}

// A PATCH that changes only a stored field must leave the type-specific ones
// alone. The update path rewrites the whole row, and mergedInput used to omit
// the ERSPAN and BareUDP columns, so renaming a tunnel cleared them.
func TestPatchingATunnelKeepsItsTypeSpecificFields(t *testing.T) {
	h := newHarness(t, testWebPath)
	c, api := session(t, h)

	create := func(body map[string]any) map[string]any {
		t.Helper()
		resp, raw := c.request(http.MethodPost, api+"/tunnels", body)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("POST /tunnels = %d, want 201\nbody: %s", resp.StatusCode, raw)
		}
		var created map[string]any
		if err := json.Unmarshal(raw, &created); err != nil {
			t.Fatalf("decoding the create response failed: %v", err)
		}
		return created
	}
	patch := func(id string) map[string]any {
		t.Helper()
		resp, raw := c.request(http.MethodPatch, api+"/tunnels/"+id, map[string]any{"display_name": "renamed"})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("PATCH /tunnels/%s = %d, want 200\nbody: %s", id, resp.StatusCode, raw)
		}
		var updated map[string]any
		if err := json.Unmarshal(raw, &updated); err != nil {
			t.Fatalf("decoding the update response failed: %v", err)
		}
		return updated
	}

	t.Run("erspan", func(t *testing.T) {
		body := formBody()
		body["tunnel_type_id"] = model.TunnelTypeERSPAN
		body["interface_name"] = "erspan-a-1"
		body["erspan_version"] = 2
		body["erspan_direction"] = "egress"
		body["erspan_hardware_id"] = 3
		body["ikey"] = 42
		body["okey"] = 42
		created := create(body)
		updated := patch(tunnelID(t, created))

		tunnel, _ := updated["tunnel"].(map[string]any)
		if tunnel["erspan_version"] != float64(2) ||
			tunnel["erspan_direction"] != "egress" ||
			tunnel["erspan_hardware_id"] != float64(3) ||
			tunnel["ikey"] != float64(42) || tunnel["okey"] != float64(42) {
			t.Fatalf("a PATCH cleared the ERSPAN fields: %+v", tunnel)
		}
	})

	t.Run("bareudp", func(t *testing.T) {
		body := formBody()
		body["tunnel_type_id"] = model.TunnelTypeBareUDP
		body["interface_name"] = "bareudp-a-1"
		body["bareudp_port"] = 4556
		body["bareudp_src_port"] = 4557
		body["bareudp_ethertype"] = "0x88be"
		created := create(body)
		updated := patch(tunnelID(t, created))

		tunnel, _ := updated["tunnel"].(map[string]any)
		if tunnel["bareudp_port"] != float64(4556) ||
			tunnel["bareudp_src_port"] != float64(4557) ||
			tunnel["bareudp_ethertype"] != "0x88be" {
			t.Fatalf("a PATCH cleared the BareUDP fields: %+v", tunnel)
		}
	})
}

// A key is meaningful to the GRE family and to ERSPAN, which is a GRE variant.
// Clearing it on the other kinds keeps the stored tunnel consistent with the
// kernel, which never has a key to put back, and stops a stale key from being
// written to the database.
func TestApplyToClearsKeysForKindsWithoutAKey(t *testing.T) {
	key := int64(42)
	for _, typeID := range []int64{
		model.TunnelTypeIPIP, model.TunnelTypeSIT, model.TunnelTypeBareUDP,
	} {
		var in validate.TunnelInput
		patch := tunnelPatch{
			TunnelTypeID: &typeID,
			IKey:         nullableInt{Set: true, Value: &key},
			OKey:         nullableInt{Set: true, Value: &key},
		}
		patch.applyTo(&in)
		if in.IKey != nil || in.OKey != nil {
			t.Errorf("type %d kept keys (%v, %v); the kernel carries none", typeID, in.IKey, in.OKey)
		}
	}

	for _, typeID := range []int64{model.TunnelTypeGRE, model.TunnelTypeERSPAN} {
		var in validate.TunnelInput
		patch := tunnelPatch{
			TunnelTypeID: &typeID,
			IKey:         nullableInt{Set: true, Value: &key},
			OKey:         nullableInt{Set: true, Value: &key},
		}
		patch.applyTo(&in)
		if in.IKey == nil || *in.IKey != key || in.OKey == nil || *in.OKey != key {
			t.Errorf("type %d lost its keys: (%v, %v)", typeID, in.IKey, in.OKey)
		}
	}
}
