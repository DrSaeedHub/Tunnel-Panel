package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestDecodeJSONEnforcesItsContract covers CR-046: the request must be JSON,
// trailing values are refused, and the decoder's own text does not reach the
// client.
func TestDecodeJSONEnforcesItsContract(t *testing.T) {
	type payload struct {
		A int `json:"a"`
	}

	decode := func(t *testing.T, contentType, body string) (*httptest.ResponseRecorder, bool, payload) {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		var dst payload
		ok := decodeJSON(rec, req, &dst)
		return rec, ok, dst
	}

	rec, ok, _ := decode(t, "text/plain", `{"a":1}`)
	if ok {
		t.Fatal("a text/plain body was accepted as JSON")
	}
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("wrong content type = %d, want 400", rec.Code)
	}
	var env ErrorEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decoding the error envelope failed: %v", err)
	}
	if env.Error.Code != CodeInvalidRequest {
		t.Errorf("error code = %q, want %q", env.Error.Code, CodeInvalidRequest)
	}

	rec, ok, _ = decode(t, "application/json", `{"a":1}{"a":2}`)
	if ok {
		t.Fatal("a body with two JSON values was accepted")
	}
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("trailing JSON = %d, want 400", rec.Code)
	}

	rec, ok, _ = decode(t, "application/json", `{`)
	if ok {
		t.Fatal("malformed JSON was accepted")
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decoding the error envelope failed: %v", err)
	}
	if strings.Contains(env.Error.Message, "unexpected end") {
		t.Errorf("the decoder's own text reached the client: %q", env.Error.Message)
	}

	rec, ok, dst := decode(t, "application/json; charset=utf-8", `{"a":1}`)
	if !ok {
		t.Fatalf("valid JSON was refused: %d %s", rec.Code, rec.Body.String())
	}
	if dst.A != 1 {
		t.Errorf("decoded a = %d, want 1", dst.A)
	}
}
