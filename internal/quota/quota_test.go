package quota

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sageparadax/Tunnel-Panel/internal/db"
	"github.com/sageparadax/Tunnel-Panel/internal/model"
)

// harness is a checker over a real database and fake counters and switches, so
// every test reads like the operations it describes: traffic moves, windows
// end, things are stopped and started.
type harness struct {
	checker *Checker
	ctx     context.Context

	now time.Time

	tunnelBytes map[string][2]uint64
	ruleBytes   map[int64][2]uint64
	destBytes   map[string][2]uint64

	tunnelEnabled map[int64]bool
	ruleEnabled   map[int64]bool
	destEnabled   map[int64]bool

	stops, starts []string
	// startErr makes every start arm fail, which is how the tests exercise a
	// subject that cannot be brought back.
	startErr error

	// stopTotal and onLimitTotal count outcomes across goroutines, which is
	// what the concurrency test observes without reading the slices under a
	// race.
	stopTotal    int64
	onLimitTotal int64
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	ctx := context.Background()
	database, err := db.Open(ctx, filepath.Join(t.TempDir(), "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	if err := db.Init(ctx, database); err != nil {
		t.Fatal(err)
	}

	h := &harness{
		ctx: ctx,
		now: time.Date(2026, 8, 20, 12, 0, 0, 0, time.UTC),

		tunnelBytes:   map[string][2]uint64{},
		ruleBytes:     map[int64][2]uint64{},
		destBytes:     map[string][2]uint64{},
		tunnelEnabled: map[int64]bool{},
		ruleEnabled:   map[int64]bool{},
		destEnabled:   map[int64]bool{},
	}

	h.checker = New(Deps{
		DB: database,
		TunnelVolume: func(name string) (uint64, uint64, bool) {
			v, ok := h.tunnelBytes[name]
			return v[0], v[1], ok
		},
		RuleVolume: func(id int64) (uint64, uint64, bool) {
			v, ok := h.ruleBytes[id]
			return v[0], v[1], ok
		},
		DestinationVolume: func(ruleID int64, address string, port int64) (uint64, uint64, bool) {
			v, ok := h.destBytes[DestinationKey(address, port)]
			return v[0], v[1], ok
		},
		StopTunnel: func(_ context.Context, id int64) error {
			atomic.AddInt64(&h.stopTotal, 1)
			h.stops = append(h.stops, "tunnel")
			h.setTunnelEnabled(t, database, id, false)
			return nil
		},
		StartTunnel: func(_ context.Context, id int64) error {
			if h.startErr != nil {
				return h.startErr
			}
			h.starts = append(h.starts, "tunnel")
			h.setTunnelEnabled(t, database, id, true)
			return nil
		},
		StopRule: func(_ context.Context, id int64) error {
			atomic.AddInt64(&h.stopTotal, 1)
			h.stops = append(h.stops, "rule")
			h.setRuleEnabled(t, database, id, false)
			return nil
		},
		StartRule: func(_ context.Context, id int64) error {
			if h.startErr != nil {
				return h.startErr
			}
			h.starts = append(h.starts, "rule")
			h.setRuleEnabled(t, database, id, true)
			return nil
		},
		SetDestinationEnabled: func(_ context.Context, destID int64, enabled bool) error {
			if enabled {
				if h.startErr != nil {
					return h.startErr
				}
				h.starts = append(h.starts, "destination")
			} else {
				atomic.AddInt64(&h.stopTotal, 1)
				h.stops = append(h.stops, "destination")
			}
			h.setDestEnabled(t, database, destID, enabled)
			return nil
		},
		OnLimit: func(int64, int64, int64, string, int64, int64, int64) {
			atomic.AddInt64(&h.onLimitTotal, 1)
		},
		Now: func() time.Time { return h.now },
	})

	// One tunnel, one rule with two destinations, all live.
	now := model.NowUTC()
	mustExec(t, database, `
		INSERT INTO Tunnel (TunnelID, TunnelTypeID, TunnelSideID, PersistenceTypeID, InterfaceName,
			LocalEndpoint, RemoteEndpoint, Ttl, Tos, Mtu, IsEnabled, IsManaged, IsNameTemplated,
			ApplyStatusID, CreatedDate, UpdatedDate, IsDeleted)
		VALUES (1, ?, ?, ?, 'gre-b-1', '203.0.113.10', '198.51.100.20', 64, 'inherit', 1397,
			1, 1, 1, ?, ?, ?, 0)`,
		model.TunnelTypeGRE, model.TunnelSideB, model.PersistenceTypeNetworkd,
		model.ApplyStatusApplied, now, now)
	mustExec(t, database, `
		INSERT INTO RouteRule (RouteRuleID, RouteRuleTitle, Description, RouteProtocolID, AddressFamilyID,
			BindAddress, BindPort, DestinationAddress, DestinationPort, NatModeID, LoadBalanceModeID,
			IsClampMssToPmtu, IsIncludeLocalOriginated, IsLoggingEnabled, IsEnabled, ApplyStatusID,
			SortOrder, CreatedDate, UpdatedDate, IsDeleted)
		VALUES (1, 'Relay', '', 10, 10, '203.0.113.10', 8080, '172.17.1.2', 8080, 10, 20,
			0, 0, 0, 1, 20, 1, ?, ?, 0)`, now, now)
	for i, address := range []string{"172.17.1.2", "172.17.2.2"} {
		mustExec(t, database, `
			INSERT INTO RouteDestination (RouteDestinationID, RouteRuleID, Address, Port, Weight,
				IsEnabled, SortOrder, IsSuppressed, CreatedDate, UpdatedDate, IsDeleted)
			VALUES (?, 1, ?, 8080, 1, 1, ?, 0, ?, ?, 0)`, i+1, address, i, now, now)
	}
	return h
}

func mustExec(t *testing.T, database *db.DB, stmt string, args ...any) {
	t.Helper()
	if _, err := database.Write.Exec(stmt, args...); err != nil {
		t.Fatalf("%s: %v", stmt[:40], err)
	}
}

func (h *harness) setTunnelEnabled(t *testing.T, database *db.DB, id int64, enabled bool) {
	t.Helper()
	v := 0
	if enabled {
		v = 1
	}
	mustExec(t, database, `UPDATE Tunnel SET IsEnabled = ? WHERE TunnelID = ?`, v, id)
	h.tunnelEnabled[id] = enabled
}

func (h *harness) setRuleEnabled(t *testing.T, database *db.DB, id int64, enabled bool) {
	t.Helper()
	v := 0
	if enabled {
		v = 1
	}
	mustExec(t, database, `UPDATE RouteRule SET IsEnabled = ? WHERE RouteRuleID = ?`, v, id)
	h.ruleEnabled[id] = enabled
}

func (h *harness) setDestEnabled(t *testing.T, database *db.DB, id int64, enabled bool) {
	t.Helper()
	v := 0
	if enabled {
		v = 1
	}
	mustExec(t, database, `UPDATE RouteDestination SET IsEnabled = ? WHERE RouteDestinationID = ?`, v, id)
	h.destEnabled[id] = enabled
}

const gigabyte = int64(1_000_000_000)

// A limit in warning mode is a line on a gauge and nothing more. Crossing it
// changes the report and changes the machine not at all.
func TestAWarningLimitReportsAndTouchesNothing(t *testing.T) {
	h := newHarness(t)
	h.tunnelBytes["gre-b-1"] = [2]uint64{0, 0}
	if err := h.checker.Set(h.ctx, Subject{ScopeID: model.QuotaScopeTunnel, TunnelID: 1},
		Limit{LimitBytes: 10 * gigabyte, ModeID: model.TrafficLimitModeWarn}); err != nil {
		t.Fatal(err)
	}

	h.tunnelBytes["gre-b-1"] = [2]uint64{8 * uint64(gigabyte), 4 * uint64(gigabyte)}
	h.checker.Sweep(h.ctx)

	status := h.checker.TunnelStatus(1)
	if status == nil {
		t.Fatal("no status for the limited tunnel")
	}
	if !status.Exhausted {
		t.Errorf("12 GB against a 10 GB limit does not read as exhausted: %+v", status)
	}
	if status.Stopped || len(h.stops) != 0 {
		t.Errorf("a warning limit stopped something: %+v, stops %v", status, h.stops)
	}
	if status.UsedBytes != 12*gigabyte {
		t.Errorf("used %d, want 12 GB", status.UsedBytes)
	}
}

// An enforcing limit stops what crossed it, exactly once, and says so.
func TestAnEnforcingLimitStopsTheTunnelOnce(t *testing.T) {
	h := newHarness(t)
	h.tunnelBytes["gre-b-1"] = [2]uint64{0, 0}
	if err := h.checker.Set(h.ctx, Subject{ScopeID: model.QuotaScopeTunnel, TunnelID: 1},
		Limit{LimitBytes: 10 * gigabyte, ModeID: model.TrafficLimitModeEnforce}); err != nil {
		t.Fatal(err)
	}

	h.tunnelBytes["gre-b-1"] = [2]uint64{11 * uint64(gigabyte), 0}
	h.checker.Sweep(h.ctx)
	h.checker.Sweep(h.ctx)
	h.checker.Sweep(h.ctx)

	if len(h.stops) != 1 {
		t.Fatalf("stopped %d times, want once: %v", len(h.stops), h.stops)
	}
	status := h.checker.TunnelStatus(1)
	if status == nil || !status.Stopped {
		t.Errorf("the status does not say the panel stopped it: %+v", status)
	}
}

// The window ending is the limit starting over: the count rebases, and what
// the panel stopped the panel starts again. An operator on a monthly plan
// should wake up on the first with everything running.
func TestTheWindowRollingOverStartsTheStoppedTunnelAgain(t *testing.T) {
	h := newHarness(t)
	h.tunnelBytes["gre-b-1"] = [2]uint64{0, 0}
	if err := h.checker.Set(h.ctx, Subject{ScopeID: model.QuotaScopeTunnel, TunnelID: 1},
		Limit{LimitBytes: 10 * gigabyte, ModeID: model.TrafficLimitModeEnforce,
			PeriodID: model.TrafficPeriodMonthly}); err != nil {
		t.Fatal(err)
	}
	h.tunnelBytes["gre-b-1"] = [2]uint64{11 * uint64(gigabyte), 0}
	h.checker.Sweep(h.ctx)
	if len(h.stops) != 1 {
		t.Fatalf("the limit did not stop the tunnel")
	}

	// September the first.
	h.now = time.Date(2026, 9, 1, 0, 5, 0, 0, time.UTC)
	h.checker.Sweep(h.ctx)

	if len(h.starts) != 1 {
		t.Fatalf("the new month did not start the tunnel again: %v", h.starts)
	}
	status := h.checker.TunnelStatus(1)
	if status == nil || status.Stopped || status.Exhausted || status.UsedBytes != 0 {
		t.Errorf("the new month's status is not a fresh one: %+v", status)
	}

	// And the traffic that then flows is counted from the rollover, not from
	// the beginning of the counters.
	h.tunnelBytes["gre-b-1"] = [2]uint64{12 * uint64(gigabyte), 0}
	h.checker.Sweep(h.ctx)
	if status := h.checker.TunnelStatus(1); status.UsedBytes != gigabyte {
		t.Errorf("used %d after the rollover, want 1 GB", status.UsedBytes)
	}
}

// Resetting the usage is buying more traffic: the count starts over and what
// was stopped runs again.
func TestResetRebasesAndStartsTheSubjectAgain(t *testing.T) {
	h := newHarness(t)
	h.ruleBytes[1] = [2]uint64{0, 0}
	if err := h.checker.Set(h.ctx, Subject{ScopeID: model.QuotaScopeRule, RouteRuleID: 1},
		Limit{LimitBytes: 5 * gigabyte, ModeID: model.TrafficLimitModeEnforce}); err != nil {
		t.Fatal(err)
	}
	h.ruleBytes[1] = [2]uint64{6 * uint64(gigabyte), 0}
	h.checker.Sweep(h.ctx)
	if len(h.stops) != 1 || h.ruleEnabled[1] {
		t.Fatalf("the limit did not stop the rule")
	}

	if err := h.checker.Reset(h.ctx, Subject{ScopeID: model.QuotaScopeRule, RouteRuleID: 1}); err != nil {
		t.Fatal(err)
	}
	if !h.ruleEnabled[1] {
		t.Error("the reset did not start the rule again")
	}
	if status := h.checker.RuleStatus(1); status == nil || status.UsedBytes != 0 || status.Stopped {
		t.Errorf("the reset did not zero the count: %+v", status)
	}
}

// Removing a limit removes the stopping with it.
func TestRemovingTheLimitStartsTheSubjectAgain(t *testing.T) {
	h := newHarness(t)
	h.ruleBytes[1] = [2]uint64{0, 0}
	if err := h.checker.Set(h.ctx, Subject{ScopeID: model.QuotaScopeRule, RouteRuleID: 1},
		Limit{LimitBytes: 5 * gigabyte, ModeID: model.TrafficLimitModeEnforce}); err != nil {
		t.Fatal(err)
	}
	h.ruleBytes[1] = [2]uint64{6 * uint64(gigabyte), 0}
	h.checker.Sweep(h.ctx)
	if h.ruleEnabled[1] {
		t.Fatal("the limit did not stop the rule")
	}

	if err := h.checker.Set(h.ctx, Subject{ScopeID: model.QuotaScopeRule, RouteRuleID: 1},
		Limit{}); err != nil {
		t.Fatal(err)
	}
	if !h.ruleEnabled[1] {
		t.Error("removing the limit did not start the rule again")
	}
	h.checker.Sweep(h.ctx)
	if status := h.checker.RuleStatus(1); status != nil {
		t.Errorf("a removed limit still reports a status: %+v", status)
	}
}

// A destination's limit stops that destination and nothing else: the rule and
// the other backend keep carrying traffic.
func TestADestinationLimitStopsOnlyThatDestination(t *testing.T) {
	h := newHarness(t)
	subject := Subject{ScopeID: model.QuotaScopeDestination, RouteRuleID: 1,
		Address: "172.17.1.2", Port: 8080}
	h.destBytes["172.17.1.2:8080"] = [2]uint64{0, 0}
	if err := h.checker.Set(h.ctx, subject,
		Limit{LimitBytes: gigabyte, ModeID: model.TrafficLimitModeEnforce}); err != nil {
		t.Fatal(err)
	}

	h.destBytes["172.17.1.2:8080"] = [2]uint64{2 * uint64(gigabyte), 0}
	h.checker.Sweep(h.ctx)

	if enabled, ok := h.destEnabled[1]; !ok || enabled {
		t.Error("the exhausted destination was not taken out of service")
	}
	if _, touched := h.destEnabled[2]; touched {
		t.Error("the other destination was touched")
	}
	if h.ruleEnabled[1] {
		t.Error("the rule itself was touched") // never set by harness = zero value false; ensure no rule stop happened
	}
	for _, stop := range h.stops {
		if stop != "destination" {
			t.Errorf("something other than the destination was stopped: %v", h.stops)
		}
	}

	_, _, destinations := h.checker.All()
	status := destinations[1]["172.17.1.2:8080"]
	if !status.Stopped {
		t.Errorf("the destination's status does not say it was stopped: %+v", status)
	}
}

// The count starts when the limit is set: traffic carried before anybody asked
// for a limit was never against one.
func TestALimitCountsFromWhenItWasSet(t *testing.T) {
	h := newHarness(t)
	h.tunnelBytes["gre-b-1"] = [2]uint64{50 * uint64(gigabyte), 20 * uint64(gigabyte)}
	if err := h.checker.Set(h.ctx, Subject{ScopeID: model.QuotaScopeTunnel, TunnelID: 1},
		Limit{LimitBytes: 10 * gigabyte}); err != nil {
		t.Fatal(err)
	}
	h.checker.Sweep(h.ctx)
	if status := h.checker.TunnelStatus(1); status.UsedBytes != 0 {
		t.Errorf("history before the limit counts against it: %+v", status)
	}

	h.tunnelBytes["gre-b-1"] = [2]uint64{51 * uint64(gigabyte), 20 * uint64(gigabyte)}
	h.checker.Sweep(h.ctx)
	if status := h.checker.TunnelStatus(1); status.UsedBytes != gigabyte {
		t.Errorf("used %d, want the 1 GB carried since the limit", status.UsedBytes)
	}
}

// A counter that cannot be read stops nothing. A tunnel must never be brought
// down because a file failed to parse.
func TestNothingIsStoppedOnACounterThatCouldNotBeRead(t *testing.T) {
	h := newHarness(t)
	h.tunnelBytes["gre-b-1"] = [2]uint64{0, 0}
	if err := h.checker.Set(h.ctx, Subject{ScopeID: model.QuotaScopeTunnel, TunnelID: 1},
		Limit{LimitBytes: 1, ModeID: model.TrafficLimitModeEnforce}); err != nil {
		t.Fatal(err)
	}
	delete(h.tunnelBytes, "gre-b-1")
	h.checker.Sweep(h.ctx)
	if len(h.stops) != 0 {
		t.Errorf("an unreadable counter stopped something: %v", h.stops)
	}
}

// The window boundaries themselves.
func TestWindowStarts(t *testing.T) {
	at := time.Date(2026, 8, 20, 15, 30, 0, 0, time.UTC) // a Thursday
	cases := []struct {
		period int64
		want   time.Time
	}{
		{model.TrafficPeriodDaily, time.Date(2026, 8, 20, 0, 0, 0, 0, time.UTC)},
		{model.TrafficPeriodWeekly, time.Date(2026, 8, 17, 0, 0, 0, 0, time.UTC)}, // Monday
		{model.TrafficPeriodMonthly, time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)},
	}
	for _, tc := range cases {
		if got := windowStart(at, tc.period); !got.Equal(tc.want) {
			t.Errorf("period %d starts %v, want %v", tc.period, got, tc.want)
		}
	}
}

// Removing a limit starts what it stopped, but if the start fails the limit row
// must stay: it is the only record that the subject is still stopped, and the
// next sweep needs it to retry.
func TestRemovingTheLimitKeepsTheRowWhenTheSubjectCannotStart(t *testing.T) {
	h := newHarness(t)
	h.ruleBytes[1] = [2]uint64{0, 0}
	subject := Subject{ScopeID: model.QuotaScopeRule, RouteRuleID: 1}
	if err := h.checker.Set(h.ctx, subject,
		Limit{LimitBytes: 5 * gigabyte, ModeID: model.TrafficLimitModeEnforce}); err != nil {
		t.Fatal(err)
	}
	h.ruleBytes[1] = [2]uint64{6 * uint64(gigabyte), 0}
	h.checker.Sweep(h.ctx)
	if h.ruleEnabled[1] {
		t.Fatal("the limit did not stop the rule")
	}

	h.startErr = errors.New("the switch refused")
	if err := h.checker.Set(h.ctx, subject, Limit{}); err == nil {
		t.Fatal("removing the limit reported success though the rule could not be started")
	}
	if h.ruleEnabled[1] {
		t.Fatal("the rule was reported as running after a failed start")
	}

	// The row is still there, so the sweep can still see the disabled subject.
	h.checker.Sweep(h.ctx)
	if status := h.checker.RuleStatus(1); status == nil || !status.Stopped {
		t.Fatalf("the limit row was lost with the failed start: %+v", status)
	}

	// Once the switch works, the same removal succeeds and stops reporting it.
	h.startErr = nil
	if err := h.checker.Set(h.ctx, subject, Limit{}); err != nil {
		t.Fatalf("removing the limit after the switch recovered failed: %v", err)
	}
	if !h.ruleEnabled[1] {
		t.Fatal("the recovered removal did not start the rule")
	}
	h.checker.Sweep(h.ctx)
	if status := h.checker.RuleStatus(1); status != nil {
		t.Errorf("the removed limit still reports a status: %+v", status)
	}
}

// Changing the period opens a new window. What the old window stopped must be
// started again, and the disabled stamp must not survive into the new one.
func TestChangingThePeriodStartsTheStoppedSubjectAgain(t *testing.T) {
	h := newHarness(t)
	h.tunnelBytes["gre-b-1"] = [2]uint64{0, 0}
	subject := Subject{ScopeID: model.QuotaScopeTunnel, TunnelID: 1}
	if err := h.checker.Set(h.ctx, subject,
		Limit{LimitBytes: 5 * gigabyte, ModeID: model.TrafficLimitModeEnforce,
			PeriodID: model.TrafficPeriodMonthly}); err != nil {
		t.Fatal(err)
	}
	h.tunnelBytes["gre-b-1"] = [2]uint64{6 * uint64(gigabyte), 0}
	h.checker.Sweep(h.ctx)
	if len(h.stops) != 1 {
		t.Fatalf("the monthly limit did not stop the tunnel")
	}

	// The same amount, a daily window: the new window has carried nothing.
	if err := h.checker.Set(h.ctx, subject,
		Limit{LimitBytes: 5 * gigabyte, ModeID: model.TrafficLimitModeEnforce,
			PeriodID: model.TrafficPeriodDaily}); err != nil {
		t.Fatalf("changing the period failed: %v", err)
	}
	if len(h.starts) != 1 {
		t.Fatalf("the new window did not start the tunnel again: %v", h.starts)
	}
	h.checker.Sweep(h.ctx)
	status := h.checker.TunnelStatus(1)
	if status == nil || status.Stopped || status.Exhausted || status.UsedBytes != 0 {
		t.Errorf("the new window's status is not a fresh one: %+v", status)
	}
}

// The same period change must keep the subject disabled if it cannot be started
// in the new window, rather than clearing the stamp and forgetting it.
func TestChangingThePeriodKeepsTheRecordWhenTheSubjectCannotStart(t *testing.T) {
	h := newHarness(t)
	h.tunnelBytes["gre-b-1"] = [2]uint64{0, 0}
	subject := Subject{ScopeID: model.QuotaScopeTunnel, TunnelID: 1}
	if err := h.checker.Set(h.ctx, subject,
		Limit{LimitBytes: 5 * gigabyte, ModeID: model.TrafficLimitModeEnforce,
			PeriodID: model.TrafficPeriodMonthly}); err != nil {
		t.Fatal(err)
	}
	h.tunnelBytes["gre-b-1"] = [2]uint64{6 * uint64(gigabyte), 0}
	h.checker.Sweep(h.ctx)

	h.startErr = errors.New("the switch refused")
	if err := h.checker.Set(h.ctx, subject,
		Limit{LimitBytes: 5 * gigabyte, ModeID: model.TrafficLimitModeEnforce,
			PeriodID: model.TrafficPeriodDaily}); err == nil {
		t.Fatal("the period change reported success though the tunnel could not be started")
	}
	h.checker.Sweep(h.ctx)
	if status := h.checker.TunnelStatus(1); status == nil || !status.Stopped {
		t.Fatalf("the disabled record was lost with the failed start: %+v", status)
	}
}
func TestADirectionalLimitCountsOnlyItsDirection(t *testing.T) {
	h := newHarness(t)
	h.tunnelBytes["gre-b-1"] = [2]uint64{0, 0}
	if err := h.checker.Set(h.ctx, Subject{ScopeID: model.QuotaScopeTunnel, TunnelID: 1},
		Limit{LimitBytes: 2 * gigabyte, ModeID: model.TrafficLimitModeEnforce,
			DirectionID: model.TrafficDirectionRx}); err != nil {
		t.Fatal(err)
	}

	// Ten gigabytes sent, one received: an rx-only limit of two is not touched.
	h.tunnelBytes["gre-b-1"] = [2]uint64{1 * uint64(gigabyte), 10 * uint64(gigabyte)}
	h.checker.Sweep(h.ctx)

	status := h.checker.TunnelStatus(1)
	if status.Exhausted || len(h.stops) != 0 {
		t.Fatalf("sent traffic counted against a received-only limit: %+v", status)
	}
	if status.UsedBytes != gigabyte {
		t.Errorf("used %d, want the 1 GB received", status.UsedBytes)
	}
	// Both directions are still reported, so the interface can show the split.
	if status.UsedRxBytes != gigabyte || status.UsedTxBytes != 10*gigabyte {
		t.Errorf("the split is wrong: rx %d, tx %d", status.UsedRxBytes, status.UsedTxBytes)
	}

	// The received side crossing it is what trips it.
	h.tunnelBytes["gre-b-1"] = [2]uint64{3 * uint64(gigabyte), 10 * uint64(gigabyte)}
	h.checker.Sweep(h.ctx)
	if len(h.stops) != 1 {
		t.Errorf("the received direction crossing the limit did not stop the tunnel")
	}
}

// Every date the checker writes carries the panel's own clock, not the wall
// clock of whatever machine ran the sweep: the tests inject Now, and so does
// everything downstream of a fake clock.
func TestTheInjectedClockStampsTheRows(t *testing.T) {
	h := newHarness(t)
	h.tunnelBytes["gre-b-1"] = [2]uint64{0, 0}
	subject := Subject{ScopeID: model.QuotaScopeTunnel, TunnelID: 1}
	if err := h.checker.Set(h.ctx, subject,
		Limit{LimitBytes: 10 * gigabyte, ModeID: model.TrafficLimitModeEnforce}); err != nil {
		t.Fatal(err)
	}
	var created, updated string
	if err := h.checker.deps.DB.Read.QueryRow(
		`SELECT CreatedDate, UpdatedDate FROM TrafficQuota WHERE TunnelID = 1 AND IsDeleted = 0`,
	).Scan(&created, &updated); err != nil {
		t.Fatal(err)
	}
	if want := model.FormatTime(h.now); created != want || updated != want {
		t.Errorf("a new limit is stamped %q / %q, want the panel's clock %q", created, updated, want)
	}

	h.now = h.now.Add(6 * time.Hour)
	h.tunnelBytes["gre-b-1"] = [2]uint64{11 * uint64(gigabyte), 0}
	h.checker.Sweep(h.ctx)
	if got := atomic.LoadInt64(&h.stopTotal); got != 1 {
		t.Fatalf("the enforcing sweep did not stop the tunnel")
	}
	if err := h.checker.deps.DB.Read.QueryRow(
		`SELECT UpdatedDate FROM TrafficQuota WHERE TunnelID = 1 AND IsDeleted = 0`,
	).Scan(&updated); err != nil {
		t.Fatal(err)
	}
	if want := model.FormatTime(h.now); updated != want {
		t.Errorf("the enforcement stamp is dated %q, want the panel's clock %q", updated, want)
	}

	h.now = h.now.Add(6 * time.Hour)
	if err := h.checker.Set(h.ctx, subject, Limit{}); err != nil {
		t.Fatal(err)
	}
	if err := h.checker.deps.DB.Read.QueryRow(
		`SELECT UpdatedDate FROM TrafficQuota WHERE TunnelID = 1 AND IsDeleted = 1`,
	).Scan(&updated); err != nil {
		t.Fatal(err)
	}
	if want := model.FormatTime(h.now); updated != want {
		t.Errorf("the removal is dated %q, want the panel's clock %q", updated, want)
	}
}

// A limit set while the counter cannot be read starts counting from the first
// reading, not from zero: the tunnel had a life before the limit, and once its
// counter appears that life must not count against the limit.
func TestALimitSetOnAnUnreadableCounterCountsFromTheFirstReading(t *testing.T) {
	h := newHarness(t)
	delete(h.tunnelBytes, "gre-b-1")
	subject := Subject{ScopeID: model.QuotaScopeTunnel, TunnelID: 1}
	if err := h.checker.Set(h.ctx, subject,
		Limit{LimitBytes: 10 * gigabyte, ModeID: model.TrafficLimitModeEnforce}); err != nil {
		t.Fatal(err)
	}
	h.checker.Sweep(h.ctx)
	if status := h.checker.TunnelStatus(1); status == nil || status.Exhausted || status.Stopped {
		t.Fatalf("an unreadable counter exhausted a fresh limit: %+v", status)
	}

	// The counter appears, carrying traffic from before the limit existed.
	h.tunnelBytes["gre-b-1"] = [2]uint64{11 * uint64(gigabyte), 0}
	h.checker.Sweep(h.ctx)
	status := h.checker.TunnelStatus(1)
	if status.Exhausted || len(h.stops) != 0 {
		t.Errorf("pre-limit traffic counted against the limit: %+v, stops %v", status, h.stops)
	}
	if status.UsedBytes != 0 {
		t.Errorf("used %d at the first reading, want 0", status.UsedBytes)
	}

	// From there on the count is ordinary.
	h.tunnelBytes["gre-b-1"] = [2]uint64{25 * uint64(gigabyte), 0}
	h.checker.Sweep(h.ctx)
	if status := h.checker.TunnelStatus(1); !status.Exhausted || len(h.stops) != 1 {
		t.Errorf("14 GB carried under the limit did not stop the tunnel: %+v, stops %v",
			status, h.stops)
	}
}

// The window ends while the counter is down: what the limit stopped runs
// again, and the new window still counts from the first real reading — the
// tunnel's whole life must not land in a window that was not running.
func TestTheWindowRollsOverWhileTheCounterIsUnreadable(t *testing.T) {
	h := newHarness(t)
	h.tunnelBytes["gre-b-1"] = [2]uint64{0, 0}
	subject := Subject{ScopeID: model.QuotaScopeTunnel, TunnelID: 1}
	if err := h.checker.Set(h.ctx, subject,
		Limit{LimitBytes: 10 * gigabyte, ModeID: model.TrafficLimitModeEnforce,
			PeriodID: model.TrafficPeriodMonthly}); err != nil {
		t.Fatal(err)
	}
	h.tunnelBytes["gre-b-1"] = [2]uint64{11 * uint64(gigabyte), 0}
	h.checker.Sweep(h.ctx)
	if len(h.stops) != 1 {
		t.Fatalf("the monthly limit did not stop the tunnel")
	}

	// September the first, with the counter still gone.
	delete(h.tunnelBytes, "gre-b-1")
	h.now = time.Date(2026, 9, 1, 0, 5, 0, 0, time.UTC)
	h.checker.Sweep(h.ctx)
	if len(h.starts) != 1 {
		t.Fatalf("the new month did not start the tunnel again: %v", h.starts)
	}
	if status := h.checker.TunnelStatus(1); status == nil || status.Stopped || status.Exhausted {
		t.Errorf("the new month's status is not a fresh one: %+v", status)
	}

	// The counter comes back carrying its whole life.
	h.tunnelBytes["gre-b-1"] = [2]uint64{12 * uint64(gigabyte), 0}
	h.checker.Sweep(h.ctx)
	status := h.checker.TunnelStatus(1)
	if status.Exhausted || len(h.stops) != 1 {
		t.Errorf("the counter's whole life counted against the new window: %+v, stops %v",
			status, h.stops)
	}
	if status.UsedBytes != 0 {
		t.Errorf("used %d at the first reading of the new window, want 0", status.UsedBytes)
	}

	// And the traffic that then flows is counted from there.
	h.tunnelBytes["gre-b-1"] = [2]uint64{13 * uint64(gigabyte), 0}
	h.checker.Sweep(h.ctx)
	if status := h.checker.TunnelStatus(1); status.UsedBytes != gigabyte {
		t.Errorf("used %d after the rollover, want 1 GB", status.UsedBytes)
	}
}

// A ticker sweep and an operator action must not both enforce the same limit.
// The checker serialises sweeping and writing, so however many sweeps race, an
// exhausted limit stops once and notifies once — not once per sweep.
func TestRacingSweepsStopAndNotifyOnce(t *testing.T) {
	h := newHarness(t)
	h.tunnelBytes["gre-b-1"] = [2]uint64{0, 0}
	if err := h.checker.Set(h.ctx, Subject{ScopeID: model.QuotaScopeTunnel, TunnelID: 1},
		Limit{LimitBytes: 10 * gigabyte, ModeID: model.TrafficLimitModeEnforce,
			PeriodID: model.TrafficPeriodTotal}); err != nil {
		t.Fatal(err)
	}
	h.tunnelBytes["gre-b-1"] = [2]uint64{11 * uint64(gigabyte), 0}

	// Released together so the sweeps actually contend, not staggered by the
	// test. No sleeps: the assertion runs once every sweep has returned.
	const sweeps = 8
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(sweeps)
	for i := 0; i < sweeps; i++ {
		go func() {
			defer wg.Done()
			<-start
			h.checker.Sweep(h.ctx)
		}()
	}
	close(start)
	wg.Wait()

	if got := atomic.LoadInt64(&h.stopTotal); got != 1 {
		t.Fatalf("the tunnel was stopped %d times by racing sweeps, want once", got)
	}
	if got := atomic.LoadInt64(&h.onLimitTotal); got != 1 {
		t.Fatalf("the limit fired %d notifications, want once", got)
	}
}

// When the enforcement stamp cannot be written the panel must not claim the
// subject was stopped or notify: it did nothing yet, and the next sweep has to
// retry. Reporting a stop here is what made the next sweep stop and notify
// again.
func TestAFailedEnforcementStampDoesNotNotifyOrStop(t *testing.T) {
	h := newHarness(t)
	h.tunnelBytes["gre-b-1"] = [2]uint64{0, 0}
	subject := Subject{ScopeID: model.QuotaScopeTunnel, TunnelID: 1}
	if err := h.checker.Set(h.ctx, subject,
		Limit{LimitBytes: 10 * gigabyte, ModeID: model.TrafficLimitModeEnforce,
			PeriodID: model.TrafficPeriodTotal}); err != nil {
		t.Fatal(err)
	}
	h.tunnelBytes["gre-b-1"] = [2]uint64{11 * uint64(gigabyte), 0}

	// The trigger refuses only an update that writes a disabled stamp, which is
	// exactly the enforcement write.
	mustExec(t, h.checker.deps.DB, `CREATE TABLE quota_fail_stamp (fail INTEGER NOT NULL)`)
	mustExec(t, h.checker.deps.DB, `INSERT INTO quota_fail_stamp VALUES (1)`)
	mustExec(t, h.checker.deps.DB, `
		CREATE TRIGGER quota_fail_stamp_update BEFORE UPDATE ON TrafficQuota
		WHEN NEW.QuotaDisabledDate IS NOT NULL
			AND (SELECT fail FROM quota_fail_stamp) = 1
		BEGIN SELECT RAISE(ABORT, 'stamp write refused'); END`)

	h.checker.Sweep(h.ctx)

	if got := atomic.LoadInt64(&h.stopTotal); got != 0 {
		t.Fatalf("the tunnel was stopped although its enforcement stamp could not be written: %d", got)
	}
	if got := atomic.LoadInt64(&h.onLimitTotal); got != 0 {
		t.Fatalf("a notification fired although the enforcement stamp could not be written: %d", got)
	}
	if status := h.checker.TunnelStatus(1); status == nil || status.Stopped {
		t.Fatalf("a failed stamp made the status claim the tunnel was stopped: %+v", status)
	}

	// Let the write through: the next sweep enforces exactly once.
	mustExec(t, h.checker.deps.DB, `UPDATE quota_fail_stamp SET fail = 0`)
	h.checker.Sweep(h.ctx)

	if got := atomic.LoadInt64(&h.stopTotal); got != 1 {
		t.Fatalf("the recovered sweep stopped the tunnel %d times, want once", got)
	}
	if got := atomic.LoadInt64(&h.onLimitTotal); got != 1 {
		t.Fatalf("the recovered sweep notified %d times, want once", got)
	}
}

// Changing the period is one operation: the new window is written before the
// subject is started again. If the write fails nothing has moved — the subject
// is not running against a row that still says the old window.
func TestChangingThePeriodDoesNotStartIfTheWindowCannotBeWritten(t *testing.T) {
	h := newHarness(t)
	h.tunnelBytes["gre-b-1"] = [2]uint64{0, 0}
	subject := Subject{ScopeID: model.QuotaScopeTunnel, TunnelID: 1}
	monthly := Limit{LimitBytes: 5 * gigabyte, ModeID: model.TrafficLimitModeEnforce,
		PeriodID: model.TrafficPeriodMonthly}
	if err := h.checker.Set(h.ctx, subject, monthly); err != nil {
		t.Fatal(err)
	}
	h.tunnelBytes["gre-b-1"] = [2]uint64{6 * uint64(gigabyte), 0}
	h.checker.Sweep(h.ctx)
	if len(h.stops) != 1 {
		t.Fatalf("the monthly limit did not stop the tunnel: %v", h.stops)
	}

	// Refuse every write to the quota row, so the window change cannot be
	// recorded.
	mustExec(t, h.checker.deps.DB, `
		CREATE TRIGGER quota_fail_update BEFORE UPDATE ON TrafficQuota
		BEGIN SELECT RAISE(ABORT, 'update refused'); END`)

	daily := Limit{LimitBytes: 5 * gigabyte, ModeID: model.TrafficLimitModeEnforce,
		PeriodID: model.TrafficPeriodDaily}
	if err := h.checker.Set(h.ctx, subject, daily); err == nil {
		t.Fatal("the period change reported success though the window could not be written")
	}
	if len(h.starts) != 0 {
		t.Fatalf("the subject was started even though the window could not be written: %v", h.starts)
	}

	// The database still holds the old month and its disabled stamp.
	stored, err := h.checker.load(h.ctx, subject)
	if err != nil {
		t.Fatal(err)
	}
	if stored == nil {
		t.Fatal("the limit row disappeared")
	}
	if stored.limit.PeriodID != model.TrafficPeriodMonthly {
		t.Errorf("the period moved to %d though the write failed", stored.limit.PeriodID)
	}
	if stored.quotaDisabled == "" {
		t.Error("the disabled stamp was lost even though the write failed")
	}
}
