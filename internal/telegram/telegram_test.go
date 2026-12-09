package telegram

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drs/gre-panel/internal/db"
	"github.com/drs/gre-panel/internal/settings"
)

func newStore(t *testing.T) (context.Context, *settings.Store) {
	t.Helper()
	ctx := context.Background()
	database, err := db.Open(ctx, filepath.Join(t.TempDir(), "panel.db"))
	if err != nil {
		t.Fatalf("opening the test database failed: %v", err)
	}
	t.Cleanup(func() { database.Close() })
	if err := db.Init(ctx, database); err != nil {
		t.Fatalf("initialising the test database failed: %v", err)
	}
	store, err := settings.New(ctx, database)
	if err != nil {
		t.Fatalf("creating the settings store failed: %v", err)
	}
	return ctx, store
}

func setSettings(t *testing.T, ctx context.Context, store *settings.Store, kv map[string]any) {
	t.Helper()
	if _, err := store.Update(ctx, kv, nil); err != nil {
		t.Fatalf("updating settings failed: %v", err)
	}
}

func TestRenderSubstitutesAndKeepsUnknown(t *testing.T) {
	out := Render("Tunnel {tunnel} is {state} ({missing})", map[string]string{
		"tunnel": "gre-a-1", "state": "Down",
	})
	if out != "Tunnel gre-a-1 is Down ({missing})" {
		t.Errorf("Render = %q", out)
	}
	if got := Render("", nil); got != "{event}: {detail}" {
		t.Errorf("empty template default = %q", got)
	}
}

func TestNotifyNeverBlocksAndDropsWhenFull(t *testing.T) {
	ctx, store := newStore(t)
	setSettings(t, ctx, store, map[string]any{"notifications.telegram.enabled": true})

	n := New(Deps{Settings: store})
	// The worker is not started, so nothing drains the queue.
	for i := 0; i < queueDepth*2; i++ {
		n.Notify(Message{Event: EventTunnelDown, Vars: map[string]string{"tunnel": "x"}})
	}
	if got := len(n.queue); got != queueDepth {
		t.Errorf("queue length = %d, want it capped at %d", got, queueDepth)
	}
}

func TestNotifyRespectsToggleAndEnabled(t *testing.T) {
	ctx, store := newStore(t)
	setSettings(t, ctx, store, map[string]any{
		"notifications.telegram.enabled":        true,
		"notifications.telegram.on_tunnel_down": false,
	})

	n := New(Deps{Settings: store})
	n.Notify(Message{Event: EventTunnelDown})
	if got := len(n.queue); got != 0 {
		t.Errorf("a disabled event enqueued %d messages, want 0", got)
	}

	n.Notify(Message{Event: EventQuota})
	if got := len(n.queue); got != 1 {
		t.Errorf("an enabled event enqueued %d messages, want 1", got)
	}

	setSettings(t, ctx, store, map[string]any{"notifications.telegram.enabled": false})
	n.Notify(Message{Event: EventQuota})
	if got := len(n.queue); got != 1 {
		t.Errorf("a message got through while disabled: queue = %d", got)
	}
}

func TestSendPostsToConfiguredBase(t *testing.T) {
	ctx, store := newStore(t)
	setSettings(t, ctx, store, map[string]any{
		"notifications.telegram.bot_token": "SECRET123",
		"notifications.telegram.chat_id":   "42",
	})

	var gotPath, gotBody string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		buf := make([]byte, r.ContentLength)
		_, _ = r.Body.Read(buf)
		gotBody = string(buf)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}))
	defer server.Close()

	n := New(Deps{
		Settings:   store,
		HTTPClient: server.Client(),
		ValidateBase: func(ctx context.Context, raw string) (string, error) {
			return server.URL, nil
		},
	})

	if err := n.Send(ctx, "hello"); err != nil {
		t.Fatalf("Send failed: %v", err)
	}
	if !strings.HasSuffix(gotPath, "/botSECRET123/sendMessage") {
		t.Errorf("path = %q, want the token in it", gotPath)
	}
	if !strings.Contains(gotBody, `"chat_id":"42"`) || !strings.Contains(gotBody, `"text":"hello"`) {
		t.Errorf("body = %q", gotBody)
	}
}

func TestSendFailureDoesNotLeakToken(t *testing.T) {
	ctx, store := newStore(t)
	setSettings(t, ctx, store, map[string]any{
		"notifications.telegram.bot_token": "SECRET123",
		"notifications.telegram.chat_id":   "42",
	})

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	base := server.URL
	server.Close() // nothing is listening now, so the request fails at dial time

	n := New(Deps{
		Settings:   store,
		HTTPClient: server.Client(),
		ValidateBase: func(ctx context.Context, raw string) (string, error) {
			return base, nil
		},
	})

	err := n.Send(ctx, "hello")
	if err == nil {
		t.Fatal("Send reported success against a closed server")
	}
	if strings.Contains(err.Error(), "SECRET123") {
		t.Errorf("the error leaked the token: %q", err.Error())
	}
}

func TestSendRefusesUpstreamRejection(t *testing.T) {
	ctx, store := newStore(t)
	setSettings(t, ctx, store, map[string]any{
		"notifications.telegram.bot_token": "SECRET123",
		"notifications.telegram.chat_id":   "42",
	})

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "description": "chat not found"})
	}))
	defer server.Close()

	n := New(Deps{
		Settings:   store,
		HTTPClient: server.Client(),
		ValidateBase: func(ctx context.Context, raw string) (string, error) {
			return server.URL, nil
		},
	})

	err := n.Send(ctx, "hello")
	if err == nil || !strings.Contains(err.Error(), "chat not found") {
		t.Errorf("error = %v, want it to carry the API description", err)
	}
}

// blockingResolver never answers until its context ends, which is how a DNS
// server that has gone quiet behaves.
type blockingResolver struct{ reached chan struct{} }

func (r blockingResolver) LookupNetIP(ctx context.Context, _, _ string) ([]netip.Addr, error) {
	close(r.reached)
	<-ctx.Done()
	return nil, ctx.Err()
}

// The resolver has to carry the context and the dialer's timeout: a lookup that
// ignores both blocks the only notification worker and Stop with it.
func TestSafeDialCarriesTheContextAndDeadlineIntoTheLookup(t *testing.T) {
	original := systemResolver
	defer func() { systemResolver = original }()

	reached := make(chan struct{})
	systemResolver = blockingResolver{reached: reached}
	dial := safeDialContext(&net.Dialer{Timeout: 50 * time.Millisecond})

	start := time.Now()
	_, err := dial(context.Background(), "tcp", "example.com:443")
	if err == nil {
		t.Fatal("a lookup that never answered produced a connection")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error = %v, want the lookup deadline to be reported", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("the lookup was not bounded: it took %v", elapsed)
	}
	select {
	case <-reached:
	default:
		t.Error("the resolver was never asked")
	}
}

// fixedResolver answers with exactly the addresses a test gives it.
type fixedResolver []netip.Addr

func (r fixedResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr(r), nil
}

// A host that resolves to a private address must still be refused, and the
// refusal must come from the same resolution that would have been dialled.
func TestSafeDialRefusesAPrivateResolution(t *testing.T) {
	original := systemResolver
	defer func() { systemResolver = original }()

	systemResolver = fixedResolver{netip.MustParseAddr("127.0.0.1")}
	dial := safeDialContext(&net.Dialer{Timeout: time.Second})
	if _, err := dial(context.Background(), "tcp", "localhost:80"); err == nil {
		t.Fatal("a loopback address was dialled")
	} else if !strings.Contains(err.Error(), "private or reserved") {
		t.Errorf("error = %v, want the private-address refusal", err)
	}
}
