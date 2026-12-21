// Package telegram delivers panel notifications to a Telegram chat.
//
// The panel produces events -- a tunnel going Down, a forwarding destination
// failing, a traffic limit reached -- and this package turns them into plain-text
// messages sent through the Telegram Bot API. It is deliberately a leaf: it
// imports only the settings store and the i18n package, and the subsystems that
// produce events depend on it through narrow function callbacks wired in main,
// never the other way round.
//
// Three properties are load-bearing:
//
//   - The queue never blocks the caller. Notify does a non-blocking send into a
//     bounded buffer and returns; a full buffer drops the message and logs it.
//     The monitor, the quota checker and the destination monitor call it from
//     their own hot paths and must never wait on a network round trip.
//   - The token is never logged or returned. It lives in a write-only setting,
//     is placed only in the request URL, and any error that could carry the URL
//     is reduced to its cause before it is wrapped or logged.
//   - The API base is validated against SSRF before every send, and the connection
//     is dialled through a guard that re-checks the resolved address.
package telegram

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sageparadax/Tunnel-Panel/internal/i18n"
	"github.com/sageparadax/Tunnel-Panel/internal/model"
	"github.com/sageparadax/Tunnel-Panel/internal/settings"
)

const (
	// queueDepth bounds the pending-message buffer. A full queue drops the
	// newest message rather than blocking the caller.
	queueDepth = 256
	// sendTimeout bounds one HTTP round trip.
	sendTimeout = 10 * time.Second
	// dialTimeout bounds the connection attempt.
	dialTimeout = 5 * time.Second
	// maxResponse caps how much of the API's answer is read.
	maxResponse = 1 << 20
)

// Event names, used both to pick the per-event setting and to fill {event}.
const (
	EventTunnelDown     = "tunnel_down"
	EventTunnelRecovery = "tunnel_recovery"
	EventQuota          = "quota"
	EventRouteDown      = "route_down"
	EventRouteRecovery  = "route_recovery"
)

// Message is one pending notification. Vars are substituted into the template at
// send time, so a template edit reaches messages already queued.
type Message struct {
	Event string
	Vars  map[string]string
}

// Deps is what the notifier needs. Everything but Settings is optional.
type Deps struct {
	Settings *settings.Store
	Log      *slog.Logger
	// HTTPClient overrides the client used to reach the API. A test supplies one
	// pointed at a local server; nil builds a client guarded against SSRF.
	HTTPClient *http.Client
	// Now is indirected for tests.
	Now func() time.Time
	// ValidateBase overrides the SSRF-validating base-URL check. A test that
	// points at a local server supplies a permissive one; nil uses the strict
	// settings.ValidateAPIBase.
	ValidateBase func(ctx context.Context, raw string) (string, error)
}

// Notifier owns the queue and the single worker that drains it.
type Notifier struct {
	settings     *settings.Store
	log          *slog.Logger
	client       *http.Client
	now          func() time.Time
	validateBase func(ctx context.Context, raw string) (string, error)

	queue   chan Message
	dropped atomic.Uint64
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup

	mu      sync.Mutex
	started bool
}

// New builds a notifier. Nothing is sent until Start is called.
func New(d Deps) *Notifier {
	log := d.Log
	if log == nil {
		log = slog.Default()
	}
	now := d.Now
	if now == nil {
		now = time.Now
	}
	validate := d.ValidateBase
	if validate == nil {
		validate = settings.ValidateAPIBase
	}
	client := d.HTTPClient
	if client == nil {
		client = &http.Client{
			Timeout: sendTimeout,
			Transport: &http.Transport{
				DialContext:           safeDialContext(&net.Dialer{Timeout: dialTimeout}),
				TLSHandshakeTimeout:   dialTimeout,
				ResponseHeaderTimeout: sendTimeout,
			},
		}
	}
	return &Notifier{
		settings:     d.Settings,
		log:          log,
		client:       client,
		now:          now,
		validateBase: validate,
		queue:        make(chan Message, queueDepth),
	}
}

// Start launches the worker that drains the queue until ctx ends.
func (n *Notifier) Start(ctx context.Context) {
	if n == nil {
		return
	}
	n.mu.Lock()
	if n.started {
		n.mu.Unlock()
		return
	}
	n.started = true
	n.ctx, n.cancel = context.WithCancel(ctx)
	runCtx := n.ctx
	n.mu.Unlock()

	n.wg.Add(1)
	go n.run(runCtx)
}

// Stop ends the worker. Messages still queued are dropped, which is correct at
// shutdown: there is no one left to deliver to.
func (n *Notifier) Stop() {
	if n == nil {
		return
	}
	n.mu.Lock()
	cancel := n.cancel
	n.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	n.wg.Wait()
}

func (n *Notifier) run(ctx context.Context) {
	defer n.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case msg := <-n.queue:
			n.deliver(ctx, msg)
		}
	}
}

// Notify enqueues a message without ever blocking. It is a no-op when
// notifications are turned off or this event is not one the operator asked for,
// so a disabled feature costs nothing and a full queue drops rather than waits.
func (n *Notifier) Notify(msg Message) {
	if n == nil || n.settings == nil {
		return
	}
	if !n.settings.Bool("notifications.telegram.enabled") {
		return
	}
	if !n.eventEnabled(msg.Event) {
		return
	}
	select {
	case n.queue <- msg:
	default:
		n.dropped.Add(1)
		n.log.Warn("the Telegram notification queue is full; dropping a message", "event", msg.Event)
	}
}

// Dropped reports how many messages were discarded because the queue was full,
// so a silent loss of notifications is visible to the operator.
func (n *Notifier) Dropped() uint64 {
	if n == nil {
		return 0
	}
	return n.dropped.Load()
}

// eventEnabled reports whether the operator wants this event. An empty or test
// event is always allowed, so a manual test is never silenced by a toggle.
func (n *Notifier) eventEnabled(event string) bool {
	key := ""
	switch event {
	case EventTunnelDown:
		key = "notifications.telegram.on_tunnel_down"
	case EventTunnelRecovery:
		key = "notifications.telegram.on_tunnel_recovery"
	case EventQuota:
		key = "notifications.telegram.on_quota"
	case EventRouteDown:
		key = "notifications.telegram.on_route_down"
	case EventRouteRecovery:
		key = "notifications.telegram.on_route_recovery"
	default:
		return true
	}
	return n.settings.Bool(key)
}

func (n *Notifier) deliver(ctx context.Context, msg Message) {
	vars := msg.Vars
	if vars == nil {
		vars = map[string]string{}
	}
	if _, ok := vars["event"]; !ok {
		vars["event"] = msg.Event
	}
	if _, ok := vars["time"]; !ok {
		vars["time"] = n.now().UTC().Format(time.RFC3339)
	}
	text := Render(n.settings.String("notifications.telegram.template"), vars)
	if err := n.send(ctx, text); err != nil {
		n.log.Warn("sending a Telegram notification failed", "event", msg.Event, "error", err)
	}
}

// Send delivers one message synchronously and reports the outcome. It is what the
// test endpoint calls: the operator is waiting for the answer, so a background
// queue would hide the result. The token is never part of the returned error.
func (n *Notifier) Send(ctx context.Context, text string) error {
	if n == nil || n.settings == nil {
		return i18n.Errorf(ctx, "Telegram notifications are not available on this instance")
	}
	return n.send(ctx, text)
}

// SendTest sends a test message, rendering the configured template with sample
// values when no explicit text is given.
func (n *Notifier) SendTest(ctx context.Context, customText string) error {
	if n == nil || n.settings == nil {
		return i18n.Errorf(ctx, "Telegram notifications are not available on this instance")
	}
	if customText != "" {
		return n.Send(ctx, customText)
	}
	vars := map[string]string{
		"event":     "test",
		"tunnel":    "gre-a-1",
		"interface": "gre-a-1",
		"state":     "Down",
		"from":      "Up",
		"to":        "Down",
		"reason":    i18n.P("this is a test message from the panel"),
		"detail":    i18n.P("this is a test message from the panel"),
		"scope":     "tunnel",
		"used":      "0",
		"limit":     "0",
		"time":      n.now().UTC().Format(time.RFC3339),
	}
	return n.Send(ctx, Render(n.settings.String("notifications.telegram.template"), vars))
}

// send performs one API call. The endpoint carries the token in its path, so no
// error raised here may include it: a *url.Error is reduced to its cause, and
// the request URL is never formatted into a message.
func (n *Notifier) send(ctx context.Context, text string) error {
	token := n.settings.Secret("notifications.telegram.bot_token")
	chat := n.settings.String("notifications.telegram.chat_id")
	if token == "" || chat == "" {
		return i18n.Errorf(ctx, "Telegram is not configured: a bot token and a chat id are both required")
	}
	base, err := n.validateBase(ctx, n.settings.String("notifications.telegram.api_base"))
	if err != nil {
		return err
	}

	payload, err := json.Marshal(map[string]any{
		"chat_id":                  chat,
		"text":                     text,
		"disable_web_page_preview": true,
	})
	if err != nil {
		return i18n.Errorf(ctx, "encoding the message: %w", err)
	}

	endpoint := base + "/bot" + token + "/sendMessage"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return i18n.Errorf(ctx, "building the request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := n.client.Do(req)
	if err != nil {
		// A *url.Error carries the full URL -- and with it the token -- in its
		// message. Reduce it to its cause -- to the last one, since a client
		// may wrap a *url.Error in another one -- before it is ever logged.
		var urlErr *url.Error
		for errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return i18n.Errorf(ctx, "the Telegram API timed out: %v", err)
		}
		return i18n.Errorf(ctx, "calling the Telegram API: %v", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if resp.StatusCode != http.StatusOK {
		return i18n.Errorf(ctx, "the Telegram API answered with status %d", resp.StatusCode)
	}
	var answer struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
	}
	if err := json.Unmarshal(body, &answer); err != nil || !answer.OK {
		if answer.Description != "" {
			return i18n.Errorf(ctx, "the Telegram API refused the message: %s", answer.Description)
		}
		return i18n.Errorf(ctx, "the Telegram API did not accept the message")
	}
	return nil
}

// ---------------------------------------------------------------- callbacks

// TunnelStateChanged is the narrow callback the monitor invokes on a transition.
// It fires only for the events the operator enabled; Notify applies the toggle.
func (n *Notifier) TunnelStateChanged(tunnelID int64, iface, from, to, reason string) {
	vars := map[string]string{
		"tunnel":    fmt.Sprintf("%d", tunnelID),
		"interface": iface,
		"from":      from,
		"to":        to,
		"state":     to,
		"reason":    reason,
	}
	switch {
	case to == "Down":
		n.Notify(Message{Event: EventTunnelDown, Vars: vars})
	case to == "Up" && (from == "Down" || from == "Degraded"):
		n.Notify(Message{Event: EventTunnelRecovery, Vars: vars})
	}
}

// QuotaExhausted is the narrow callback the quota checker invokes when it stops
// a subject at its limit.
func (n *Notifier) QuotaExhausted(scope int64, tunnelID, ruleID int64, address string, port, used, limit int64) {
	subject := fmt.Sprintf("%d", tunnelID)
	if scope == model.QuotaScopeRule || scope == model.QuotaScopeDestination {
		subject = fmt.Sprintf("%d", ruleID)
	}
	vars := map[string]string{
		"scope":  scopeName(scope),
		"tunnel": fmt.Sprintf("%d", tunnelID),
		"rule":   fmt.Sprintf("%d", ruleID),
		"detail": fmt.Sprintf("%s %s reached its limit", scopeName(scope), subject),
		"used":   fmt.Sprintf("%d", used),
		"limit":  fmt.Sprintf("%d", limit),
	}
	if address != "" {
		vars["detail"] = fmt.Sprintf("destination %s:%d reached its limit", address, port)
	}
	n.Notify(Message{Event: EventQuota, Vars: vars})
}

// RouteDestinationChanged is the narrow callback the destination monitor invokes
// when a destination changes state.
func (n *Notifier) RouteDestinationChanged(ruleID int64, title, address string, port int, from, to, detail string) {
	vars := map[string]string{
		"rule":    title,
		"tunnel":  fmt.Sprintf("%d", ruleID),
		"address": fmt.Sprintf("%s:%d", address, port),
		"from":    from,
		"to":      to,
		"state":   to,
		"detail":  detail,
	}
	switch {
	case to == "Down":
		n.Notify(Message{Event: EventRouteDown, Vars: vars})
	case to == "Up" && from == "Down":
		n.Notify(Message{Event: EventRouteRecovery, Vars: vars})
	}
}

func scopeName(scope int64) string {
	switch scope {
	case model.QuotaScopeTunnel:
		return "tunnel"
	case model.QuotaScopeRule:
		return "rule"
	case model.QuotaScopeDestination:
		return "destination"
	}
	return "subject"
}
