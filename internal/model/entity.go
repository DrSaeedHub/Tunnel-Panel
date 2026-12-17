package model

import (
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"time"
)

// TimeFormat is the ISO-8601 UTC layout used for every date column (§6).
// Milliseconds are always emitted and the trailing Z is literal, so the text
// sorts lexicographically in exactly chronological order.
const TimeFormat = "2006-01-02T15:04:05.000Z"

// NowUTC returns the current time in the canonical storage format.
func NowUTC() string { return FormatTime(time.Now()) }

// FormatTime renders t in the canonical storage format, converting to UTC first.
func FormatTime(t time.Time) string { return t.UTC().Format(TimeFormat) }

// ParseTime parses a canonical storage timestamp.
func ParseTime(s string) (time.Time, error) { return time.Parse(TimeFormat, s) }

// Numeric bounds used by domain validation (§7.3 / §11).
const (
	MinPort          = 0
	MaxPort          = 65535
	MinPrefixLength  = 0
	MaxPrefixLength  = 128
	MinLossPercent   = 0
	MaxLossPercent   = 100
)

// validatePort reports an error when v is not a valid port number.
func validatePort(v int64) error {
	if v < MinPort || v > MaxPort {
		return fmt.Errorf("port %d must be between %d and %d", v, MinPort, MaxPort)
	}
	return nil
}

// validatePrefixLength reports an error when v is not a valid CIDR prefix
// length for either address family.
func validatePrefixLength(v int64) error {
	if v < MinPrefixLength || v > MaxPrefixLength {
		return fmt.Errorf("prefix length %d must be between %d and %d", v, MinPrefixLength, MaxPrefixLength)
	}
	return nil
}

// validateIP reports an error when s is non-empty and is not a parsable IP
// address.
func validateIP(s string) error {
	if s == "" {
		return nil
	}
	if _, err := netip.ParseAddr(s); err != nil {
		return fmt.Errorf("%q is not a valid IP address", s)
	}
	return nil
}

// validateCIDR reports an error when s is non-empty and is not a parsable CIDR
// network.
func validateCIDR(s string) error {
	if s == "" {
		return nil
	}
	if _, err := netip.ParsePrefix(s); err != nil {
		return fmt.Errorf("%q is not a valid CIDR network", s)
	}
	return nil
}

// validateLossPercent reports an error when v is not a valid loss percentage.
func validateLossPercent(v float64) error {
	if v < MinLossPercent || v > MaxLossPercent {
		return fmt.Errorf("loss percent %f must be between %d and %d", v, MinLossPercent, MaxLossPercent)
	}
	return nil
}

// safeAddInt64 returns a+b, or an error when the addition would overflow or
// underflow int64.
func safeAddInt64(a, b int64) (int64, error) {
	if b > 0 && a > math.MaxInt64-b {
		return 0, fmt.Errorf("int64 overflow adding %d to %d", b, a)
	}
	if b < 0 && a < math.MinInt64-b {
		return 0, fmt.Errorf("int64 underflow adding %d to %d", b, a)
	}
	return a + b, nil
}

// validateInt64NonNeg reports an error when v is negative, which is the
// underflow guard for cumulative counters.
func validateInt64NonNeg(v int64, field string) error {
	if v < 0 {
		return fmt.Errorf("%s must not be negative, got %d", field, v)
	}
	return nil
}

// Standard carries the columns every entity table has (§6). Rows are
// soft-deleted; business rows are never hard-deleted.
type Standard struct {
	CreatedDate string `json:"created_date"`
	UpdatedDate string `json:"updated_date"`
	IsDeleted   bool   `json:"is_deleted"`
}

// AppUser is a panel operator. TokenVersion increments on password change,
// which invalidates every JWT issued before the change.
type AppUser struct {
	UserID           int64   `json:"user_id"`
	Username         string  `json:"username"`
	PasswordHash     string  `json:"-"` // never serialised
	IsActive         bool    `json:"is_active"`
	LastLoginDate    *string `json:"last_login_date"`
	FailedLoginCount int     `json:"failed_login_count"`
	LockedUntilDate  *string `json:"locked_until_date"`
	TokenVersion     int64   `json:"token_version"`
	Standard
}

// Tunnel is the desired state of one tunnel and the source of truth for it.
// Unit files are rendered output, never state.
//
// The Monitor* fields are nullable overrides: NULL means "inherit the global
// setting", which is what powers the inherit/override control in the UI (§6).
// QuotaStatus is one traffic limit as it stands: what was allowed, what has
// been used, and whether the panel has acted on it. It is computed by the
// quota checker and embedded wherever the limited thing appears.
type QuotaStatus struct {
	LimitBytes int64 `json:"limit_bytes"`
	ModeID     int64 `json:"mode_id"`
	PeriodID   int64 `json:"period_id"`
	// DirectionID says which direction counts: both together, received only,
	// or sent only.
	DirectionID int64 `json:"direction_id"`
	// UsedBytes is what has counted so far — the selected direction only.
	UsedBytes int64 `json:"used_bytes"`
	// UsedRxBytes and UsedTxBytes are the window's two directions separately,
	// so the interface can show the split whatever the limit counts.
	UsedRxBytes int64 `json:"used_rx_bytes"`
	UsedTxBytes int64 `json:"used_tx_bytes"`
	// PeriodStart is when the current counting window began.
	PeriodStart string `json:"period_start,omitempty"`
	// Exhausted reports that usage has reached the limit.
	Exhausted bool `json:"exhausted"`
	// Stopped reports that the panel disabled the subject because of this
	// limit, which only the enforcing mode does. It clears when the window
	// rolls over, when usage is reset, or when the limit is removed.
	Stopped bool `json:"stopped"`
}

type Tunnel struct {
	TunnelID          int64   `json:"tunnel_id"`
	TunnelTypeID      int64   `json:"tunnel_type_id"`
	TunnelSideID      int64   `json:"tunnel_side_id"`
	PersistenceTypeID int64   `json:"persistence_type_id"`
	InterfaceName     string  `json:"interface_name"`
	DisplayName       *string `json:"display_name"`
	TunnelNumber      *int64  `json:"tunnel_number"`
	LocalEndpoint     string  `json:"local_endpoint"`
	RemoteEndpoint    string  `json:"remote_endpoint"`
	BindDevice        *string `json:"bind_device"`

	Ttl  int64  `json:"ttl"`
	Tos  string `json:"tos"`
	Mtu  int64  `json:"mtu"`
	IKey *int64 `json:"ikey"`
	OKey *int64 `json:"okey"`

	HasInputChecksum   bool `json:"has_input_checksum"`
	HasOutputChecksum  bool `json:"has_output_checksum"`
	HasInputSequence   bool `json:"has_input_sequence"`
	HasOutputSequence  bool `json:"has_output_sequence"`
	IsPathMtuDiscovery bool `json:"is_path_mtu_discovery"`
	IsIgnoreDf         bool `json:"is_ignore_df"`

	FwMark        *int64 `json:"fwmark"`
	TxQueueLength *int64 `json:"tx_queue_length"`

	// IPv6 tunnel modes only.
	HopLimit     *int64  `json:"hop_limit"`
	EncapLimit   *int64  `json:"encap_limit"`
	TrafficClass *string `json:"traffic_class"`
	FlowLabel    *string `json:"flow_label"`

	// ERSPAN tunnel modes only (erspan-version/index/direction/hardware-id).
	ErspanVersion    *int64  `json:"erspan_version"`
	ErspanIndex      *int64  `json:"erspan_index"`
	ErspanDirection  *string `json:"erspan_direction"`
	ErspanHardwareID *int64  `json:"erspan_hardware_id"`

	// BareUDP tunnel modes only (port/src-port/ethertype).
	BareUDPPort      *int64  `json:"bareudp_port"`
	BareUDPSrcPort   *int64  `json:"bareudp_src_port"`
	BareUDPEtherType *string `json:"bareudp_ethertype"`

	AddressPoolID   *int64 `json:"address_pool_id"`
	IsEnabled       bool   `json:"is_enabled"`
	IsManaged       bool   `json:"is_managed"`
	IsNameTemplated bool   `json:"is_name_templated"`

	ApplyStatusID   int64   `json:"apply_status_id"`
	LastAppliedDate *string `json:"last_applied_date"`
	LastApplyError  *string `json:"last_apply_error"`

	Note     *string `json:"note"`
	TagsJson *string `json:"tags_json"`

	// Per-tunnel monitoring overrides; NULL means inherit.
	MonitorIntervalSeconds     *float64 `json:"monitor_interval_seconds"`
	MonitorTimeoutSeconds      *float64 `json:"monitor_timeout_seconds"`
	MonitorPacketSize          *int64   `json:"monitor_packet_size"`
	MonitorWindowSize          *int64   `json:"monitor_window_size"`
	MonitorDegradedLossPercent *float64 `json:"monitor_degraded_loss_percent"`
	MonitorDownLossPercent     *float64 `json:"monitor_down_loss_percent"`
	MonitorDegradedRttMs       *float64 `json:"monitor_degraded_rtt_ms"`
	MonitorStateChangeSamples  *int64   `json:"monitor_state_change_samples"`
	MonitorTarget              *string  `json:"monitor_target"`
	IsMonitorEnabled           *bool    `json:"is_monitor_enabled"`

	Standard
}

// TunnelAddress is one address on a tunnel. A tunnel may carry several; the
// panel never assumes exactly one.
type TunnelAddress struct {
	TunnelAddressID int64   `json:"tunnel_address_id"`
	TunnelID        int64   `json:"tunnel_id"`
	Address         string  `json:"address"`
	PrefixLength    int64   `json:"prefix_length"`
	PeerAddress     *string `json:"peer_address"`
	AddressFamilyID int64   `json:"address_family_id"`
	IsPrimary       bool    `json:"is_primary"`
	SortOrder       int64   `json:"sort_order"`
	Standard
}

// AddressPool is a range that point-to-point tunnel subnets are allocated from.
// IsPublicRange marks globally routable ranges: usable, but only deliberately.
type AddressPool struct {
	AddressPoolID    int64  `json:"address_pool_id"`
	AddressPoolTitle string `json:"address_pool_title"`
	Cidr             string `json:"cidr"`
	PrefixLength     int64  `json:"prefix_length"`
	IsPublicRange    bool   `json:"is_public_range"`
	IsEnabled        bool   `json:"is_enabled"`
	Description      string `json:"description"`
	Standard
}

// MonitorSample is one aggregated monitoring bucket for one tunnel.
type MonitorSample struct {
	MonitorSampleID int64    `json:"monitor_sample_id"`
	TunnelID        int64    `json:"tunnel_id"`
	BucketStartDate string   `json:"bucket_start_date"`
	SentCount       int64    `json:"sent_count"`
	ReceivedCount   int64    `json:"received_count"`
	LossPercent     float64  `json:"loss_percent"`
	RttMinMs        *float64 `json:"rtt_min_ms"`
	RttAvgMs        *float64 `json:"rtt_avg_ms"`
	RttMaxMs        *float64 `json:"rtt_max_ms"`
	RttMdevMs       *float64 `json:"rtt_mdev_ms"`
	JitterMs        *float64 `json:"jitter_ms"`
	MonitorStateID  int64    `json:"monitor_state_id"`
	Standard
}

// MonitorEvent records one state machine transition.
type MonitorEvent struct {
	MonitorEventID     int64    `json:"monitor_event_id"`
	TunnelID           int64    `json:"tunnel_id"`
	FromMonitorStateID int64    `json:"from_monitor_state_id"`
	ToMonitorStateID   int64    `json:"to_monitor_state_id"`
	Reason             string   `json:"reason"`
	LossPercent        *float64 `json:"loss_percent"`
	RttAvgMs           *float64 `json:"rtt_avg_ms"`
	CreatedDate        string   `json:"created_date"`
}

// DiagnosticRun is one diagnostic execution and its result.
type DiagnosticRun struct {
	DiagnosticRunID  int64   `json:"diagnostic_run_id"`
	TunnelID         *int64  `json:"tunnel_id"`
	DiagnosticTypeID int64   `json:"diagnostic_type_id"`
	ParamsJson       string  `json:"params_json"`
	ResultJson       *string `json:"result_json"`
	StartedDate      string  `json:"started_date"`
	FinishedDate     *string `json:"finished_date"`
	IsSuccess        bool    `json:"is_success"`
	Standard
}

// InterfaceTrafficCounter persists cumulative volume across reboots and across
// interface recreation, both of which reset the kernel counters (§11.3).
type InterfaceTrafficCounter struct {
	InterfaceTrafficCounterID int64  `json:"interface_traffic_counter_id"`
	InterfaceName             string `json:"interface_name"`
	InterfaceIndex            int64  `json:"interface_index"`
	RxBytesTotal              int64  `json:"rx_bytes_total"`
	TxBytesTotal              int64  `json:"tx_bytes_total"`
	LastRawRxBytes            int64  `json:"last_raw_rx_bytes"`
	LastRawTxBytes            int64  `json:"last_raw_tx_bytes"`
	LastSeenDate              string `json:"last_seen_date"`
	Standard
}

// RouteRule is the desired state of one port forwarding rule and the source of
// truth for it. The generated netfilter ruleset is rendered output, never state.
//
// SortOrder matters: overlapping matches resolve first-match-wins, so the
// operator controls the order rules are emitted in.
type RouteRule struct {
	RouteRuleID    int64  `json:"route_rule_id"`
	RouteRuleTitle string `json:"route_rule_title"`
	Description    string `json:"description"`

	RouteProtocolID int64 `json:"route_protocol_id"`
	AddressFamilyID int64 `json:"address_family_id"`

	BindAddress      string  `json:"bind_address"`
	BindPort         int64   `json:"bind_port"`
	BindPortRangeEnd *int64  `json:"bind_port_range_end"`
	BindInterface    *string `json:"bind_interface"`

	DestinationAddress      string `json:"destination_address"`
	DestinationPort         int64  `json:"destination_port"`
	DestinationPortRangeEnd *int64 `json:"destination_port_range_end"`

	NatModeID         int64   `json:"nat_mode_id"`
	SnatAddress       *string `json:"snat_address"`
	LoadBalanceModeID int64   `json:"load_balance_mode_id"`

	// TunnelID is set when the destination is reached through a tunnel this
	// panel manages, which is what makes MSS clamping default on and what lets a
	// route report a tunnel outage as its own impairment.
	TunnelID *int64 `json:"tunnel_id"`

	IsClampMssToPmtu         bool   `json:"is_clamp_mss_to_pmtu"`
	IsIncludeLocalOriginated bool   `json:"is_include_local_originated"`
	IsLoggingEnabled         bool   `json:"is_logging_enabled"`
	FwMark                   *int64 `json:"fwmark"`

	MaxConnectionsPerSource *int64 `json:"max_connections_per_source"`
	ConnectionRateLimit     *int64 `json:"connection_rate_limit"`

	IsEnabled       bool    `json:"is_enabled"`
	ApplyStatusID   int64   `json:"apply_status_id"`
	LastAppliedDate *string `json:"last_applied_date"`
	LastApplyError  *string `json:"last_apply_error"`

	SortOrder int64   `json:"sort_order"`
	TagsJson  *string `json:"tags_json"`

	// Monitoring, as the rule's own policy. Every field is optional and
	// inherits the panel-wide setting when it is not set, which is the same
	// arrangement a tunnel's probe settings use. A destination may override
	// any of them again.
	IsMonitorEnabled *bool `json:"is_monitor_enabled"`
	// MonitorModeID decides what a failed destination costs: reporting only,
	// or being taken out of the rotation until it answers again.
	MonitorModeID            *int64   `json:"monitor_mode_id"`
	MonitorIntervalSeconds   *float64 `json:"monitor_interval_seconds"`
	MonitorTimeoutSeconds    *float64 `json:"monitor_timeout_seconds"`
	MonitorFailureThreshold  *int64   `json:"monitor_failure_threshold"`
	MonitorRecoveryThreshold *int64   `json:"monitor_recovery_threshold"`

	Standard
}

// RouteDestination is one destination of a rule. A single-destination rule has
// exactly one row: the schema does not special-case it, so load balancing is
// only ever a mode change rather than a different shape of record.
type RouteDestination struct {
	RouteDestinationID int64  `json:"route_destination_id"`
	RouteRuleID        int64  `json:"route_rule_id"`
	Address            string `json:"address"`
	Port               int64  `json:"port"`
	PortRangeEnd       *int64 `json:"port_range_end"`
	Weight             int64  `json:"weight"`
	IsEnabled          bool   `json:"is_enabled"`
	SortOrder          int64  `json:"sort_order"`

	// Monitoring for this destination alone. Unset means whatever the rule
	// says, which in turn means whatever the panel-wide setting says.
	IsMonitorEnabled *bool `json:"is_monitor_enabled"`
	// MonitorPort is what to knock on, when that is not where the traffic
	// goes. A relay carrying UDP has nothing to knock on at all otherwise:
	// silence from a UDP port proves nothing, and a TCP health port beside
	// it proves something.
	MonitorPort              *int64   `json:"monitor_port"`
	MonitorIntervalSeconds   *float64 `json:"monitor_interval_seconds"`
	MonitorTimeoutSeconds    *float64 `json:"monitor_timeout_seconds"`
	MonitorFailureThreshold  *int64   `json:"monitor_failure_threshold"`
	MonitorRecoveryThreshold *int64   `json:"monitor_recovery_threshold"`

	// IsSuppressed is the monitor's own doing and never the operator's: a
	// destination it has taken out of the rotation because it stopped
	// answering. It is kept apart from IsEnabled so that recovering a
	// destination never re-enables one an operator switched off by hand, and
	// so the interface can say which of the two happened.
	IsSuppressed bool `json:"is_suppressed"`
	Standard
}

// SourceList is a named set of addresses an operator maintains once and points
// several forwarding rules at.
//
// The name is what a rule refers to and what the interface shows; the slug is
// what the generated ruleset calls the kernel object, derived once at creation
// so that renaming a list never renames a set out from under a rule that is
// pointing at it.
type SourceList struct {
	SourceListID int64  `json:"source_list_id"`
	Name         string `json:"name"`
	Description  string `json:"description"`
	Slug         string `json:"slug"`
	// IsBuiltIn marks a list the panel shipped with. It is an ordinary row that
	// may be edited or deleted; the flag only records where it came from, so
	// seeding never puts back one that was deliberately removed.
	IsBuiltIn bool `json:"is_built_in"`
	Standard
}

// SourceListEntry is one address or range in a list. A bare address is stored
// as a single-host prefix, so everything downstream handles one shape.
type SourceListEntry struct {
	SourceListEntryID int64  `json:"source_list_entry_id"`
	SourceListID      int64  `json:"source_list_id"`
	Cidr              string `json:"cidr"`
	AddressFamilyID   int64  `json:"address_family_id"`
	Description       string `json:"description"`
	Standard
}

// RouteAllowedSource restricts which source addresses may use a relay. With no
// rows the relay is open to every source that can reach the bind address.
type RouteAllowedSource struct {
	RouteAllowedSourceID int64  `json:"route_allowed_source_id"`
	RouteRuleID          int64  `json:"route_rule_id"`
	Cidr                 string `json:"cidr"`
	Description          string `json:"description"`
	Standard
}

// RouteTrafficCounter persists cumulative relay volume across rule rebuilds,
// which happen on every edit, enable, disable, reboot and reconcile repair
// (§5.2 of the port forwarding specification).
//
// The LastRaw* columns hold the kernel counters at the last sample, already
// folded into the totals, which is what makes a counter that went backwards
// recognisable as a reset rather than as negative traffic.
type RouteTrafficCounter struct {
	RouteTrafficCounterID int64  `json:"route_traffic_counter_id"`
	RouteRuleID           int64  `json:"route_rule_id"`
	RxBytesTotal          int64  `json:"rx_bytes_total"`
	TxBytesTotal          int64  `json:"tx_bytes_total"`
	RxPacketsTotal        int64  `json:"rx_packets_total"`
	TxPacketsTotal        int64  `json:"tx_packets_total"`
	LastRawRxBytes        int64  `json:"last_raw_rx_bytes"`
	LastRawTxBytes        int64  `json:"last_raw_tx_bytes"`
	LastRawRxPackets      int64  `json:"last_raw_rx_packets"`
	LastRawTxPackets      int64  `json:"last_raw_tx_packets"`
	LastSeenDate          string `json:"last_seen_date"`
	Standard
}

// RouteTrafficSample is one aggregated traffic bucket for one rule.
type RouteTrafficSample struct {
	RouteTrafficSampleID int64  `json:"route_traffic_sample_id"`
	RouteRuleID          int64  `json:"route_rule_id"`
	BucketStartDate      string `json:"bucket_start_date"`
	RxBytes              int64  `json:"rx_bytes"`
	TxBytes              int64  `json:"tx_bytes"`
	RxPackets            int64  `json:"rx_packets"`
	TxPackets            int64  `json:"tx_packets"`
	ActiveConnections    int64  `json:"active_connections"`
	NewConnections       int64  `json:"new_connections"`
	Standard
}

// AppSetting is one persisted override of a setting default. Settings with no
// row here take the default declared in internal/settings.
type AppSetting struct {
	SettingKey      string `json:"setting_key"`
	ValueJson       string `json:"value_json"`
	UpdatedByUserID *int64 `json:"updated_by_user_id"`
	UpdatedDate     string `json:"updated_date"`
}

// AuditLog is one audited request. RequestJson has secrets redacted;
// OperationsJson records every netlink call or command executed with its result.
type AuditLog struct {
	AuditLogID     int64   `json:"audit_log_id"`
	AuditActionID  int64   `json:"audit_action_id"`
	UserID         *int64  `json:"user_id"`
	TargetType     string  `json:"target_type"`
	TargetID       string  `json:"target_id"`
	RequestJson    string  `json:"request_json"`
	OperationsJson string  `json:"operations_json"`
	IsSuccess      bool    `json:"is_success"`
	ErrorMessage   *string `json:"error_message"`
	DurationMs     int64   `json:"duration_ms"`
	ClientIp       string `json:"client_ip"`
	CreatedDate    string `json:"created_date"`
}

// Standard has no domain-constrained fields.
func (s Standard) Validate() error { return nil }

func (u AppUser) Validate() error {
	if err := validateInt64NonNeg(u.TokenVersion, "token_version"); err != nil {
		return err
	}
	if err := validateInt64NonNeg(int64(u.FailedLoginCount), "failed_login_count"); err != nil {
		return err
	}
	return nil
}

func (q QuotaStatus) Validate() error {
	fields := []struct {
		v   int64
		name string
	}{
		{q.LimitBytes, "limit_bytes"},
		{q.UsedBytes, "used_bytes"},
		{q.UsedRxBytes, "used_rx_bytes"},
		{q.UsedTxBytes, "used_tx_bytes"},
	}
	for _, f := range fields {
		if err := validateInt64NonNeg(f.v, f.name); err != nil {
			return err
		}
	}
	return nil
}

func (t Tunnel) Validate() error {
	if t.BareUDPPort != nil {
		if err := validatePort(*t.BareUDPPort); err != nil {
			return fmt.Errorf("bareudp_port: %w", err)
		}
	}
	if t.BareUDPSrcPort != nil {
		if err := validatePort(*t.BareUDPSrcPort); err != nil {
			return fmt.Errorf("bareudp_src_port: %w", err)
		}
	}
	if err := validateIP(t.LocalEndpoint); err != nil {
		return fmt.Errorf("local_endpoint: %w", err)
	}
	if err := validateIP(t.RemoteEndpoint); err != nil {
		return fmt.Errorf("remote_endpoint: %w", err)
	}
	if t.MonitorDegradedLossPercent != nil {
		if err := validateLossPercent(*t.MonitorDegradedLossPercent); err != nil {
			return fmt.Errorf("monitor_degraded_loss_percent: %w", err)
		}
	}
	if t.MonitorDownLossPercent != nil {
		if err := validateLossPercent(*t.MonitorDownLossPercent); err != nil {
			return fmt.Errorf("monitor_down_loss_percent: %w", err)
		}
	}
	return nil
}

func (a TunnelAddress) Validate() error {
	if err := validatePrefixLength(a.PrefixLength); err != nil {
		return fmt.Errorf("prefix_length: %w", err)
	}
	if err := validateIP(a.Address); err != nil {
		return fmt.Errorf("address: %w", err)
	}
	if a.PeerAddress != nil {
		if err := validateIP(*a.PeerAddress); err != nil {
			return fmt.Errorf("peer_address: %w", err)
		}
	}
	return nil
}

func (p AddressPool) Validate() error {
	if err := validatePrefixLength(p.PrefixLength); err != nil {
		return fmt.Errorf("prefix_length: %w", err)
	}
	if err := validateCIDR(p.Cidr); err != nil {
		return fmt.Errorf("cidr: %w", err)
	}
	return nil
}

func (s MonitorSample) Validate() error {
	if err := validateInt64NonNeg(s.SentCount, "sent_count"); err != nil {
		return err
	}
	if err := validateInt64NonNeg(s.ReceivedCount, "received_count"); err != nil {
		return err
	}
	if err := validateLossPercent(s.LossPercent); err != nil {
		return fmt.Errorf("loss_percent: %w", err)
	}
	return nil
}

func (e MonitorEvent) Validate() error {
	if e.LossPercent != nil {
		if err := validateLossPercent(*e.LossPercent); err != nil {
			return fmt.Errorf("loss_percent: %w", err)
		}
	}
	return nil
}

func (d DiagnosticRun) Validate() error { return nil }

func (c InterfaceTrafficCounter) Validate() error {
	fields := []struct {
		v   int64
		name string
	}{
		{c.RxBytesTotal, "rx_bytes_total"},
		{c.TxBytesTotal, "tx_bytes_total"},
		{c.LastRawRxBytes, "last_raw_rx_bytes"},
		{c.LastRawTxBytes, "last_raw_tx_bytes"},
	}
	for _, f := range fields {
		if err := validateInt64NonNeg(f.v, f.name); err != nil {
			return err
		}
	}
	return nil
}

func (r RouteRule) Validate() error {
	if err := validatePort(r.BindPort); err != nil {
		return fmt.Errorf("bind_port: %w", err)
	}
	if r.BindPortRangeEnd != nil {
		if err := validatePort(*r.BindPortRangeEnd); err != nil {
			return fmt.Errorf("bind_port_range_end: %w", err)
		}
	}
	if err := validatePort(r.DestinationPort); err != nil {
		return fmt.Errorf("destination_port: %w", err)
	}
	if r.DestinationPortRangeEnd != nil {
		if err := validatePort(*r.DestinationPortRangeEnd); err != nil {
			return fmt.Errorf("destination_port_range_end: %w", err)
		}
	}
	if err := validateIP(r.BindAddress); err != nil {
		return fmt.Errorf("bind_address: %w", err)
	}
	if err := validateIP(r.DestinationAddress); err != nil {
		return fmt.Errorf("destination_address: %w", err)
	}
	if r.SnatAddress != nil {
		if err := validateIP(*r.SnatAddress); err != nil {
			return fmt.Errorf("snat_address: %w", err)
		}
	}
	return nil
}

func (d RouteDestination) Validate() error {
	if err := validatePort(d.Port); err != nil {
		return fmt.Errorf("port: %w", err)
	}
	if d.PortRangeEnd != nil {
		if err := validatePort(*d.PortRangeEnd); err != nil {
			return fmt.Errorf("port_range_end: %w", err)
		}
	}
	if d.MonitorPort != nil {
		if err := validatePort(*d.MonitorPort); err != nil {
			return fmt.Errorf("monitor_port: %w", err)
		}
	}
	if err := validateIP(d.Address); err != nil {
		return fmt.Errorf("address: %w", err)
	}
	return nil
}

func (s SourceList) Validate() error { return nil }

func (e SourceListEntry) Validate() error {
	if err := validateCIDR(e.Cidr); err != nil {
		return fmt.Errorf("cidr: %w", err)
	}
	return nil
}

func (s RouteAllowedSource) Validate() error {
	if err := validateCIDR(s.Cidr); err != nil {
		return fmt.Errorf("cidr: %w", err)
	}
	return nil
}

func (c RouteTrafficCounter) Validate() error {
	fields := []struct {
		v   int64
		name string
	}{
		{c.RxBytesTotal, "rx_bytes_total"},
		{c.TxBytesTotal, "tx_bytes_total"},
		{c.RxPacketsTotal, "rx_packets_total"},
		{c.TxPacketsTotal, "tx_packets_total"},
		{c.LastRawRxBytes, "last_raw_rx_bytes"},
		{c.LastRawTxBytes, "last_raw_tx_bytes"},
		{c.LastRawRxPackets, "last_raw_rx_packets"},
		{c.LastRawTxPackets, "last_raw_tx_packets"},
	}
	for _, f := range fields {
		if err := validateInt64NonNeg(f.v, f.name); err != nil {
			return err
		}
	}
	return nil
}

func (s RouteTrafficSample) Validate() error {
	fields := []struct {
		v   int64
		name string
	}{
		{s.RxBytes, "rx_bytes"},
		{s.TxBytes, "tx_bytes"},
		{s.RxPackets, "rx_packets"},
		{s.TxPackets, "tx_packets"},
		{s.ActiveConnections, "active_connections"},
		{s.NewConnections, "new_connections"},
	}
	for _, f := range fields {
		if err := validateInt64NonNeg(f.v, f.name); err != nil {
			return err
		}
	}
	return nil
}

func (s AppSetting) Validate() error { return nil }

func (a AuditLog) Validate() error {
	if err := validateIP(a.ClientIp); err != nil {
		return fmt.Errorf("client_ip: %w", err)
	}
	return nil
}

// CR-025: custom JSON unmarshalers run domain validation on every decode.

func (t *Tunnel) UnmarshalJSON(raw []byte) error {
	type tunnel Tunnel
	var aux tunnel
	if err := json.Unmarshal(raw, &aux); err != nil {
		return err
	}
	*t = Tunnel(aux)
	return t.Validate()
}

func (a *TunnelAddress) UnmarshalJSON(raw []byte) error {
	type tunnelAddress TunnelAddress
	var aux tunnelAddress
	if err := json.Unmarshal(raw, &aux); err != nil {
		return err
	}
	*a = TunnelAddress(aux)
	return a.Validate()
}

func (p *AddressPool) UnmarshalJSON(raw []byte) error {
	type addressPool AddressPool
	var aux addressPool
	if err := json.Unmarshal(raw, &aux); err != nil {
		return err
	}
	*p = AddressPool(aux)
	return p.Validate()
}

func (s *MonitorSample) UnmarshalJSON(raw []byte) error {
	type monitorSample MonitorSample
	var aux monitorSample
	if err := json.Unmarshal(raw, &aux); err != nil {
		return err
	}
	*s = MonitorSample(aux)
	return s.Validate()
}

func (e *MonitorEvent) UnmarshalJSON(raw []byte) error {
	type monitorEvent MonitorEvent
	var aux monitorEvent
	if err := json.Unmarshal(raw, &aux); err != nil {
		return err
	}
	*e = MonitorEvent(aux)
	return e.Validate()
}

func (c *InterfaceTrafficCounter) UnmarshalJSON(raw []byte) error {
	type interfaceTrafficCounter InterfaceTrafficCounter
	var aux interfaceTrafficCounter
	if err := json.Unmarshal(raw, &aux); err != nil {
		return err
	}
	*c = InterfaceTrafficCounter(aux)
	return c.Validate()
}

func (r *RouteRule) UnmarshalJSON(raw []byte) error {
	type routeRule RouteRule
	var aux routeRule
	if err := json.Unmarshal(raw, &aux); err != nil {
		return err
	}
	*r = RouteRule(aux)
	return r.Validate()
}

func (d *RouteDestination) UnmarshalJSON(raw []byte) error {
	type routeDestination RouteDestination
	var aux routeDestination
	if err := json.Unmarshal(raw, &aux); err != nil {
		return err
	}
	*d = RouteDestination(aux)
	return d.Validate()
}

func (e *SourceListEntry) UnmarshalJSON(raw []byte) error {
	type sourceListEntry SourceListEntry
	var aux sourceListEntry
	if err := json.Unmarshal(raw, &aux); err != nil {
		return err
	}
	*e = SourceListEntry(aux)
	return e.Validate()
}

func (s *RouteAllowedSource) UnmarshalJSON(raw []byte) error {
	type routeAllowedSource RouteAllowedSource
	var aux routeAllowedSource
	if err := json.Unmarshal(raw, &aux); err != nil {
		return err
	}
	*s = RouteAllowedSource(aux)
	return s.Validate()
}

func (c *RouteTrafficCounter) UnmarshalJSON(raw []byte) error {
	type routeTrafficCounter RouteTrafficCounter
	var aux routeTrafficCounter
	if err := json.Unmarshal(raw, &aux); err != nil {
		return err
	}
	*c = RouteTrafficCounter(aux)
	return c.Validate()
}

func (s *RouteTrafficSample) UnmarshalJSON(raw []byte) error {
	type routeTrafficSample RouteTrafficSample
	var aux routeTrafficSample
	if err := json.Unmarshal(raw, &aux); err != nil {
		return err
	}
	*s = RouteTrafficSample(aux)
	return s.Validate()
}

func (u *AppUser) UnmarshalJSON(raw []byte) error {
	type appUser AppUser
	var aux appUser
	if err := json.Unmarshal(raw, &aux); err != nil {
		return err
	}
	*u = AppUser(aux)
	return u.Validate()
}

func (q *QuotaStatus) UnmarshalJSON(raw []byte) error {
	type quotaStatus QuotaStatus
	var aux quotaStatus
	if err := json.Unmarshal(raw, &aux); err != nil {
		return err
	}
	*q = QuotaStatus(aux)
	return q.Validate()
}

func (a *AuditLog) UnmarshalJSON(raw []byte) error {
	type auditLog AuditLog
	var aux auditLog
	if err := json.Unmarshal(raw, &aux); err != nil {
		return err
	}
	*a = AuditLog(aux)
	return a.Validate()
}
