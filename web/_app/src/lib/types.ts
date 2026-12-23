/**
 * TypeScript mirrors of the backend's JSON shapes.
 *
 * Every type here was read off the Go structs in `internal/`; nothing is
 * invented. Where the backend sends a pointer it is `| null` here, because the
 * difference between "unset" and "zero" is load-bearing throughout the panel —
 * a null monitoring override means inherit, not off.
 */

// ---------------------------------------------------------------- lookups

/** Fixed lookup identifiers, spaced by ten (internal/model/lookup.go). */
export const TunnelType = {
  GRE: 10,
  GRETAP: 20,
  IP6GRE: 30,
  IP6GRETAP: 40,
  IPIP: 50,
  SIT: 60,
  ERSPAN: 70,
  BAREUDP: 80,
} as const
export const TunnelSide = { A: 10, B: 20 } as const
export const PersistenceType = { Systemd: 10, Networkd: 20, Runtime: 30 } as const
export const MonitorState = {
  Unknown: 10,
  Up: 20,
  Degraded: 30,
  Down: 40,
  Disabled: 50,
} as const
export const ApplyStatus = {
  Pending: 10,
  Applied: 20,
  Failed: 30,
  Inconsistent: 40,
} as const
export const ReconcileStatus = {
  InSync: 10,
  Drifted: 20,
  Missing: 30,
  Unmanaged: 40,
  Inconsistent: 50,
} as const

export type MonitorStateId = (typeof MonitorState)[keyof typeof MonitorState]

// ---------------------------------------------------------------- auth

export interface User {
  user_id: number
  username: string
  is_active: boolean
  last_login_date: string | null
  failed_login_count: number
  locked_until_date: string | null
  created_date: string
}

export interface Session {
  user: User
  access_expires_at: string
  refresh_expires_at: string
  csrf_token: string
}

// ---------------------------------------------------------------- system

export interface BuildInfo {
  version: string
  commit: string
  date: string
}

export interface ComponentHealth {
  name: string
  status: string
  detail?: string
  data?: Record<string, unknown>
}

export interface HealthResponse {
  status: string
  version: string
  uptime_seconds: number
  setup_required: boolean
  components: ComponentHealth[]
  checked_at: string
}

/** One release, as the release host describes it. */
export interface UpdateRelease {
  version: string
  name?: string
  url?: string
  published_at?: string
  notes?: string
  /** A release the repository published as a pre-release. */
  prerelease?: boolean
}

/** The repository's releases, newest first, for the rollback picker. */
export interface UpdateReleasesResponse {
  releases: UpdateRelease[]
}

/**
 * The last update this panel started, including one that is still going.
 *
 * It outlives the panel process: an update restarts the panel, so the stage is
 * read back from the transient unit the installer runs in rather than held in
 * memory by the process that started it.
 */
export interface UpdateRun {
  stage: 'idle' | 'running' | 'succeeded' | 'failed'
  target_version?: string
  from_version?: string
  started_at?: string
  finished_at?: string
  error?: string
  unit?: string
  started_by?: string
  /** The tail of the installer's own output, which is the evidence on a failure. */
  log?: string[]
}

export interface UpdateStatus {
  current_version: string
  latest: UpdateRelease
  update_available: boolean
  checked_at?: string
  /** A lookup is in flight; the answer is worth asking for again shortly. */
  checking: boolean
  error?: string
  /** Why a newer release is not offered, when the reason is not "up to date". */
  note?: string
  source: string
  /** Whether the panel checks by itself, as opposed to only when asked. */
  enabled: boolean
  state: UpdateRun
  /** Whether this installation can install an update from the panel at all. */
  can_apply: boolean
  reason?: string
}

export interface SystemInfo {
  build: BuildInfo
  runtime: {
    go_version: string
    os: string
    arch: string
    hostname: string
    pid: number
    uid: number
    is_root: boolean
    dev_mode: boolean
    uptime_seconds: number
  }
  paths: {
    data_dir: string
    database_path: string
    systemd_dir: string
    networkd_dir: string
    ip_bin: string
    systemctl_bin: string
  }
  serving: {
    bind_host: string
    bind_port: number
    web_path: string
    base_path: string
    api_base_path: string
  }
  kernel: { release: string; loaded_modules: Record<string, boolean> }
  started_at: string
}

export interface Capabilities {
  iproute2_version?: string
  tunnel_types: {
    tunnel_type_id: number
    title: string
    supported: boolean
    link_manager: string
    note?: string
    candidates?: string[]
    state?: 'supported' | 'unsupported' | 'unknown'
  }[]
  persistence: {
    persistence_type_id: number
    title: string
    available: boolean
    note?: string
  }[]
  link_managers: Record<string, unknown>
  tools: { name: string; path?: string; available: boolean; version?: string }[]
  kernel: { release: string; loaded_modules: Record<string, boolean> }
  complete: boolean
}

// ---------------------------------------------------------------- settings

export type SettingKind = 'bool' | 'int' | 'float' | 'string' | 'enum' | 'json' | 'lookup'

/** One selectable value of a lookup-typed setting. */
export interface SettingOption {
  value: number
  label: string
}

export interface SettingConstraints {
  min?: number
  max?: number
  enum_values?: string[]
  lookup_table?: string
  /** Rows of `lookup_table`, resolved by the backend so a select can be built. */
  options?: SettingOption[]
  json_shape?: string
  pattern?: string
  nullable: boolean
}

export interface SettingSchemaEntry {
  key: string
  type: SettingKind
  category: string
  /**
   * The setting's name, in the language of the request. Absent from a backend
   * that predates it, in which case the label is worked out from the key.
   */
  label?: string
  description: string
  default: unknown
  constraints: SettingConstraints
  restart_required: boolean
  unit?: string
  value: unknown
}

export interface SettingsSchemaResponse {
  settings: SettingSchemaEntry[]
  categories: string[]
}

export interface SettingsResponse {
  settings: Record<string, unknown>
}

// ---------------------------------------------------------------- tunnels

export interface TunnelAddress {
  tunnel_address_id: number
  tunnel_id: number
  address: string
  prefix_length: number
  peer_address: string | null
  address_family_id: number
  is_primary: boolean
  sort_order: number
  created_date: string
  updated_date: string
  is_deleted: boolean
}

export interface Tunnel {
  tunnel_id: number
  tunnel_type_id: number
  tunnel_side_id: number
  persistence_type_id: number
  interface_name: string
  display_name: string | null
  tunnel_number: number | null
  local_endpoint: string
  remote_endpoint: string
  bind_device: string | null

  ttl: number
  tos: string
  mtu: number
  ikey: number | null
  okey: number | null

  has_input_checksum: boolean
  has_output_checksum: boolean
  has_input_sequence: boolean
  has_output_sequence: boolean
  is_path_mtu_discovery: boolean
  is_ignore_df: boolean

  fwmark: number | null
  tx_queue_length: number | null
  hop_limit: number | null
  encap_limit: number | null
  traffic_class: string | null
  flow_label: string | null

  // ERSPAN tunnel modes only.
  erspan_version: number | null
  erspan_index: number | null
  erspan_direction: string | null
  erspan_hardware_id: number | null

  // BareUDP tunnel modes only.
  bareudp_port: number | null
  bareudp_src_port: number | null
  bareudp_ethertype: string | null

  address_pool_id: number | null
  is_enabled: boolean
  is_managed: boolean
  is_name_templated: boolean

  apply_status_id: number
  last_applied_date: string | null
  last_apply_error: string | null

  note: string | null
  tags_json: string | null

  // Per-tunnel monitoring overrides; null means inherit from the global value.
  monitor_interval_seconds: number | null
  monitor_timeout_seconds: number | null
  monitor_packet_size: number | null
  monitor_window_size: number | null
  monitor_degraded_loss_percent: number | null
  monitor_down_loss_percent: number | null
  monitor_degraded_rtt_ms: number | null
  monitor_state_change_samples: number | null
  monitor_target: string | null
  is_monitor_enabled: boolean | null

  created_date: string
  updated_date: string
  is_deleted: boolean

  addresses: TunnelAddress[]
}

export interface ObservedLink {
  exists: boolean
  kind?: string
  index?: number
  mtu?: number
  oper_state?: string
  is_up: boolean
  is_lower_up: boolean
  flags?: string[]
  local_endpoint?: string
  remote_endpoint?: string
  addresses?: string[]
}

export interface TunnelResponse {
  tunnel: Tunnel
  observed: ObservedLink | null
}

export interface TunnelListResponse {
  tunnels: TunnelResponse[]
  total: number
  limit: number
  offset: number
}

export interface PlanStep {
  kind: string
  description: string
  interface?: string
  argv?: string[]
  path?: string
}

export interface PlannedFile {
  path: string
  content: string
  mode?: number
  action?: string
}

export interface ValidationWarning {
  code: string
  message: string
  field?: string
}

export interface Plan {
  operation: string
  interface: string
  tunnel_id?: number
  steps: PlanStep[]
  rollback: PlanStep[]
  files: PlannedFile[]
  requires_recreate: boolean
  recreate_reasons?: string[]
  warnings?: ValidationWarning[]
  verification?: string[]
}

export interface VerifyCheck {
  name: string
  ok: boolean
  detail?: string
  expected?: string
  actual?: string
  fatal: boolean
  skipped?: boolean
}

export interface VerifyReport {
  ok: boolean
  checks: VerifyCheck[]
  failures?: string[]
  oper_state?: string
}

/**
 * One component of the encapsulation overhead (MtuTerm in internal/validate).
 * The name is a fixed English phrase -- "outer IPv4 header", "GRE key" -- that
 * the locale tables translate; the type used to say label/detail, which the
 * backend never sends, so the breakdown tooltip listed nothing but ": 20 B".
 */
export interface MtuTerm {
  name: string
  bytes: number
}

export interface MtuAdvice {
  requested: number
  overhead: number
  underlay_mtu: number
  underlay_device?: string
  recommended: number
  matches: boolean
  breakdown: MtuTerm[]
}

export interface Diff {
  field: string
  from: string
  to: string
  in_place: boolean
  describe?: string
}

export interface Warning {
  code: string
  message: string
  field?: string
  /** The figures the message is built from, so it can be said in the operator's language. */
  details?: Record<string, unknown>
}

export interface CreateResponse {
  tunnel: Tunnel
  plan: Plan
  verification: VerifyReport
  warnings: Warning[]
}

export interface PreviewResponse {
  plan: Plan
  mtu: MtuAdvice
  warnings: Warning[]
  diffs?: Diff[]
  tunnel: Tunnel
}

export interface ActionResponse {
  action: string
  tunnel: Tunnel
  plan: Plan
  verification: VerifyReport
  warnings: Warning[]
}

export interface DeleteReport {
  tunnel_id: number
  interface: string
  plan: Plan
  interface_found: boolean
  files_removed: string[]
  files_absent: string[]
}

export interface SideRole {
  slot: string
  label: string
  endpoints: string
  address_in_subnet: string
  name_substitution: string
}

export interface SideInfo {
  summary: string
  sides: SideRole[]
  identical_on_both_ends: string[]
  tunnel_side_ids: Record<string, number>
}

export interface PairingCodeResponse {
  pairing_code: string
  summary: Record<string, unknown>
  note: string
}

export interface TunnelInput {
  tunnel_id?: number
  tunnel_type_id: number
  tunnel_side_id: number
  persistence_type_id: number
  interface_name: string
  display_name?: string
  tunnel_number: number | null
  local_endpoint: string
  remote_endpoint: string
  bind_device?: string
  ttl: number
  tos: string
  mtu: number
  ikey: number | null
  okey: number | null
  has_input_checksum: boolean
  has_output_checksum: boolean
  has_input_sequence: boolean
  has_output_sequence: boolean
  is_path_mtu_discovery: boolean
  is_ignore_df: boolean
  fwmark: number | null
  tx_queue_length: number | null
  hop_limit: number | null
  encap_limit: number | null
  traffic_class?: string
  flow_label?: string
  erspan_version?: number | null
  erspan_index?: number | null
  erspan_direction?: string
  erspan_hardware_id?: number | null
  bareudp_port?: number | null
  bareudp_src_port?: number | null
  bareudp_ethertype?: string
  address_pool_id: number | null
  addresses: AddressInput[]
  is_enabled: boolean
  force?: boolean
}

export interface AddressInput {
  address: string
  prefix_length: number
  peer_address?: string
  is_primary: boolean
}

/**
 * The pool a pairing code named, as this server sees it.
 *
 * Pool ids are rows in one server's database, so the id on the code means
 * nothing here. The backend matches the range instead and says what it found:
 * `matched` (the tunnel is on this server's pool), `disabled` (the range exists
 * here but cannot be allocated from), or `missing` (nothing here holds it).
 */
export interface PairedPoolHint {
  cidr: string
  address_pool_title?: string
  prefix_length?: number
  status: 'matched' | 'disabled' | 'missing'
  address_pool_id?: number
}

export interface FromPairingCodeResponse {
  tunnel: TunnelInput
  address_pool?: PairedPoolHint | null
  summary: Record<string, unknown>
  note: string
}

// ---------------------------------------------------------------- pools

export interface Pool {
  address_pool_id: number
  address_pool_title: string
  cidr: string
  prefix_length: number
  is_public_range: boolean
  is_enabled: boolean
  description: string
}

export interface PoolCapacity {
  address_pool_id: number
  scheme: string
  prefix_length: number
  capacity: number
  max_tunnel_number: number
  is_public_range: boolean
  error?: string
}

export interface PoolResponse extends Pool {
  capacity: PoolCapacity
  in_use: number
}

// ---------------------------------------------------------------- monitoring

export interface MonitorStats {
  sent: number
  received: number
  lost: number
  pending: number
  loss_percent: number
  rtt_min_ms: number | null
  rtt_avg_ms: number | null
  rtt_max_ms: number | null
  rtt_mdev_ms: number | null
  jitter_ms: number | null
  last_rtt_ms: number | null
  last_reply_at: string | null
  last_error?: string
}

export interface MonitorSnapshot {
  tunnel_id: number
  interface_name: string
  monitor_state_id: number
  state: string
  reason?: string
  stats: MonitorStats
  source?: string
  target?: string
  enabled: boolean
  since: string
  updated_at: string
}

export interface MonitorEvent {
  monitor_event_id: number
  tunnel_id: number
  from_monitor_state_id: number
  to_monitor_state_id: number
  from_state: string
  to_state: string
  reason: string
  loss_percent: number | null
  rtt_avg_ms: number | null
  created_date: string
}

export interface MonitorStatusResponse extends MonitorSnapshot {
  events: MonitorEvent[]
}

export interface MonitorSummaryResponse {
  tunnels: MonitorSnapshot[]
  total: number
  counts: Record<string, number>
  running: number
}

export interface MonitorHistoryPoint {
  bucket_start: string
  sent_count: number
  received_count: number
  loss_percent: number
  rtt_min_ms: number | null
  rtt_avg_ms: number | null
  rtt_max_ms: number | null
  jitter_ms: number | null
  worst_monitor_state_id: number
  worst_state: string
  samples: number
}

export interface MonitorHistoryResponse {
  tunnel_id: number
  points: MonitorHistoryPoint[]
  total: number
  resolution_seconds: number
}

// ---------------------------------------------------------------- metrics

export interface CpuUsage {
  name: string
  usage_percent: number
  user_percent: number
  system_percent: number
  iowait_percent: number
  steal_percent: number
  idle_percent: number
  nice_percent?: number
  irq_percent?: number
  softirq_percent?: number
}

export interface LoadAverage {
  one: number
  five: number
  fifteen: number
  running_entities: number
  total_entities: number
}

export interface Memory {
  total_bytes: number
  free_bytes: number
  available_bytes: number
  buffers_bytes: number
  cached_bytes: number
  used_bytes: number
  used_percent: number
  unavailable_bytes: number
  unavailable_percent: number
}

export interface Swap {
  configured: boolean
  total_bytes: number
  free_bytes: number
  used_bytes: number
  used_percent: number
}

export interface Disk {
  device: string
  mount_point: string
  fs_type: string
  options?: string
  is_pseudo: boolean
  total_bytes: number
  used_bytes: number
  available_bytes: number
  used_percent: number
  inodes_total: number
  inodes_used: number
  inodes_free: number
  inodes_used_percent: number
  error?: string
}

export interface InterfaceCounters {
  rx_bytes: number
  tx_bytes: number
  rx_packets: number
  tx_packets: number
  rx_errors: number
  tx_errors: number
  rx_dropped: number
  tx_dropped: number
}

export interface NetInterface {
  name: string
  index: number
  class: string
  is_loopback: boolean
  kind?: string
  mtu?: number
  oper_state?: string
  is_up: boolean
  flags?: string[]
  primary_address?: string
  addresses?: string[]
  counters: InterfaceCounters
  rx_bytes_per_second: number
  tx_bytes_per_second: number
  rx_bytes_since_boot: number
  tx_bytes_since_boot: number
  rx_bytes_since_install: number
  tx_bytes_since_install: number
}

export interface NetworkTotals {
  rx_bytes_per_second: number
  tx_bytes_per_second: number
  rx_bytes_since_boot: number
  tx_bytes_since_boot: number
  rx_bytes_since_install: number
  tx_bytes_since_install: number
}

/**
 * One forwarding rule's live relay traffic, multiplexed into the metrics
 * stream rather than carried on a second one.
 */
export interface RelayTraffic {
  route_rule_id: number
  title: string
  rx_bytes_per_second: number
  tx_bytes_per_second: number
  /** The kernel's own counters, zeroed by every rebuild of the ruleset. */
  rx_bytes_since_boot: number
  tx_bytes_since_boot: number
  /** The panel's totals, folded across those resets. Never added to the above. */
  rx_bytes_since_creation: number
  tx_bytes_since_creation: number
  active_connections: number
  new_connections_per_second: number
}

export interface RelayTotals {
  routes: number
  rx_bytes_per_second: number
  tx_bytes_per_second: number
  active_connections: number
}

export interface MetricsSnapshot {
  at: string
  cpu: CpuUsage[]
  load: LoadAverage
  memory: Memory
  swap: Swap
  disks: Disk[]
  network: { interfaces: NetInterface[]; totals: NetworkTotals }
  /** Absent on an instance with no forwarding rules, rather than empty. */
  routes?: RelayTraffic[]
  route_totals: RelayTotals
  interval_seconds: number
  errors?: string[]
}

export interface MetricsHistoryResponse {
  points: MetricsSnapshot[]
  total: number
}

// ---------------------------------------------------------------- diagnostics

export interface DiagnosticRun {
  diagnostic_run_id: number
  tunnel_id: number | null
  diagnostic_type_id: number
  type: string
  params: unknown
  result?: unknown
  started_date: string
  finished_date?: string
  is_success: boolean
  running: boolean
}

export interface PingPacket {
  sequence: number
  success: boolean
  rtt_ms?: number
  size?: number
  from?: string
  kind?: string
  error?: string
  at: string
}

export interface PingSummary {
  sent: number
  received: number
  loss_percent: number
  rtt_min_ms: number | null
  rtt_avg_ms: number | null
  rtt_max_ms: number | null
  rtt_mdev_ms: number | null
  jitter_ms: number | null
  reported_mtu?: number
  too_large_to_send?: boolean
  answered_by?: string[]
  packets?: PingPacket[]
}

export interface PingResult {
  cancelled: boolean
  source: string
  target: string
  summary: PingSummary
}

export interface Evidence {
  name: string
  detail: string
  data?: unknown
}

export interface AnalyzeResult {
  verdict: string
  confidence: string
  summary: string
  suggested_fix?: string[]
  evidence: Evidence[]
  checked_at: string
}

export interface MtuStep {
  packet_size: number
  fits: boolean
  detail?: string
  reported_mtu?: number
}

export interface MtuResult {
  source: string
  target: string
  path: string
  discovered_path_mtu: number
  reported_path_mtu?: number
  recommended_tunnel_mtu: number
  current_tunnel_mtu: number
  overhead: number
  matches: boolean
  steps: MtuStep[]
  detail: string
  applied: boolean
}

export interface MtuProbeResponse {
  result: MtuResult
  run?: DiagnosticRun
  apply?: { method: string; path: string; body: Record<string, unknown> }
}

export interface Hop {
  ttl: number
  addresses?: string[]
  rtts_ms?: number[]
  reached: boolean
  timeout: boolean
  detail?: string
}

export interface TracerouteResult {
  source: string
  target: string
  path: string
  hops: Hop[]
  reached: boolean
  detail: string
}

export interface CountersResponse {
  interface_name: string
  counters: InterfaceCounters
  deltas: InterfaceCounters
  rx_bytes_per_second: number
  tx_bytes_per_second: number
  interval_seconds: number
  sampled_at: string
}

// ---------------------------------------------------------------- reconcile

/**
 * One attribute that differs between what the panel stored and what the host
 * holds (FieldDiff in internal/reconcile). The wire names are desired/actual;
 * this type said expected/observed, so every diff rendered both values blank.
 */
export interface FieldDiff {
  field: string
  /** What the panel has stored. */
  desired: string
  /** What the host actually holds. */
  actual: string
}

export interface ReconcileItem {
  tunnel_id?: number
  interface_name: string
  /** What the operator called the tunnel, when the panel has a record for it. */
  display_name?: string
  reconcile_status_id: number
  status: string
  detail: string
  diffs?: FieldDiff[]
  observed?: Record<string, unknown>
  legacy?: Record<string, unknown>
  actions: string[]
  is_ignored: boolean
}

/** One line of the forwarding half of the reconcile report. */
export interface ReconcileRouteItem {
  route_rule_id?: number
  title: string
  reconcile_status_id: number
  status: string
  detail: string
  diffs?: FieldDiff[]
  actions: string[]
  /** How many rules the panel intends for this row, and how many exist. */
  expected_rules: number
  installed_rules: number
  /** Foreign rules claiming this one's traffic. Reported, never removed. */
  shadows?: ForeignRule[]
}

/** What the forwarding half observed about the host rather than one rule. */
export interface ReconcileRouteFindings {
  backend: string
  readable: boolean
  detail?: string
  enabled_rules: number
  ip_forwarding_enabled: boolean
  ip_forwarding_expected: boolean
  ip_forwarding_panel_managed: boolean
  missing_jumps?: string[]
  foreign_readable: boolean
  foreign_managers?: string[]
  foreign_shadows?: (ForeignRule & { shadows_route_rule_ids: number[] })[]
  notes?: string[]
}

export interface ReconcileReport {
  checked_at: string
  items: ReconcileItem[]
  counts: Record<string, number>
  routes: ReconcileRouteItem[]
  route_counts: Record<string, number>
  route_findings: ReconcileRouteFindings
}

// ---------------------------------------------------------------- audit

export interface AuditEntry {
  audit_log_id: number
  audit_action_id: number
  action: string
  user_id: number | null
  username?: string
  target_type: string
  target_id: string
  request: unknown
  operations: unknown
  is_success: boolean
  error_message?: string
  duration_ms: number
  client_ip: string
  created_date: string
}

export interface AuditResponse {
  entries: AuditEntry[]
  total: number
  limit: number
  offset: number
  actions: string[]
}

// ---------------------------------------------------------------- interfaces

export interface HostInterface {
  name: string
  index: number
  mtu: number
  kind?: string
  oper_state?: string
  flags?: string[]
  is_up: boolean
  is_lower_up: boolean
  is_running?: boolean
  addresses?: { address: string; prefix_length: number; family: string }[]
  class: string
}

export interface InterfacesResponse {
  interfaces: HostInterface[]
  total: number
}

export interface Route {
  destination: string
  gateway?: string
  device: string
  is_default: boolean
  protocol?: string
}

export interface RoutesResponse {
  routes: Route[]
  total: number
  default_route_devices: string[]
}

// ---------------------------------------------------------------- backup

export interface BackupImportAction {
  kind: string
  target: string
  action: string
  detail?: string
  error?: string
}

export interface BackupImportResponse {
  actions: BackupImportAction[]
  dry_run?: boolean
  applied?: boolean
}

// ---------------------------------------------------------------- forwarding
//
// The port forwarding subsystem. `Route` above is a kernel routing-table entry
// from `/system/routes` and is a different thing entirely; a forwarding rule is
// a `RouteRule` here as it is in the database.

/** Fixed lookup identifiers for forwarding (internal/model/lookup.go). */
export const RouteProtocol = { TCP: 10, UDP: 20, Both: 30 } as const
export const NatMode = { Masquerade: 10, Snat: 20, None: 30 } as const
export const LoadBalanceMode = { None: 10, RoundRobin: 20, SourceHash: 30, Weighted: 40 } as const
/** What a rule does about a destination that stops answering. */
export const RouteMonitorMode = { Report: 10, Failover: 20 } as const
export const AddressFamily = { IPv4: 10, IPv6: 20 } as const

/**
 * A rule's state as the panel reports it.
 *
 * `impaired` is the one that matters: the rules are installed exactly as
 * intended and the tunnel they relay over is down, so the rule is neither
 * healthy nor broken and must not be presented as either.
 */
export type RouteHealthState =
  | 'disabled'
  | 'pending'
  | 'healthy'
  | 'impaired'
  | 'failed'
  | 'inconsistent'

export interface RouteDestination {
  route_destination_id: number
  route_rule_id: number
  address: string
  port: number
  port_range_end: number | null
  weight: number
  is_enabled: boolean
  sort_order: number

  /** Null means whatever the rule says, which means whatever the panel says. */
  is_monitor_enabled: boolean | null
  /** What to knock on, when that is not where the traffic goes. */
  monitor_port: number | null
  monitor_interval_seconds: number | null
  monitor_timeout_seconds: number | null
  monitor_failure_threshold: number | null
  monitor_recovery_threshold: number | null
  /** The monitor took this destination out of the rotation; the operator did not. */
  is_suppressed: boolean
  created_date: string
  updated_date: string
  is_deleted: boolean
}

/**
 * A named set of addresses several forwarding rules can allow at once.
 *
 * The reason it exists is repetition: a relay serving one mobile operator
 * needs several hundred ranges, and the next relay serving the same operator
 * needs the same several hundred. Kept in a list they have one home, and
 * editing them reaches every rule that allows them.
 */
export interface SourceList {
  source_list_id: number
  name: string
  description: string
  /** What the generated ruleset calls this list's set. Stable across a rename. */
  slug: string
  /** Shipped with the panel rather than created here. Editable all the same. */
  is_built_in: boolean
  entries: SourceListEntry[]
  /** How many live forwarding rules allow it, which is what blocks a delete. */
  used_by: number
  created_date: string
  updated_date: string
}

export interface SourceListEntry {
  source_list_entry_id: number
  source_list_id: number
  cidr: string
  address_family_id: number
  description: string
}

export interface SourceListsResponse {
  source_lists: SourceList[]
  total: number
}

export interface RouteAllowedSource {
  route_allowed_source_id: number
  route_rule_id: number
  cidr: string
  description: string
  created_date: string
  updated_date: string
  is_deleted: boolean
}

export interface RouteRule {
  route_rule_id: number
  route_rule_title: string
  description: string

  route_protocol_id: number
  address_family_id: number

  bind_address: string
  bind_port: number
  bind_port_range_end: number | null
  bind_interface: string | null

  destination_address: string
  destination_port: number
  destination_port_range_end: number | null

  nat_mode_id: number
  snat_address: string | null
  load_balance_mode_id: number

  tunnel_id: number | null

  is_clamp_mss_to_pmtu: boolean
  is_include_local_originated: boolean
  is_logging_enabled: boolean
  fwmark: number | null

  max_connections_per_source: number | null
  connection_rate_limit: number | null

  is_enabled: boolean
  apply_status_id: number
  last_applied_date: string | null
  last_apply_error: string | null

  sort_order: number
  tags_json: string | null

  /** Monitoring, as this rule's policy. Null on any of them means inherit. */
  is_monitor_enabled: boolean | null
  monitor_mode_id: number | null
  monitor_interval_seconds: number | null
  monitor_timeout_seconds: number | null
  monitor_failure_threshold: number | null
  monitor_recovery_threshold: number | null

  created_date: string
  updated_date: string
  is_deleted: boolean

  destinations: RouteDestination[]
  allowed_sources: RouteAllowedSource[]
  /** The shared lists this rule allows, in addition to the addresses above. */
  source_lists: SourceList[]
}

/** The health of the tunnel a rule relays over, when it has one. */
export interface RouteTunnelHealth {
  tunnel_id: number
  interface_name: string
  /** What the operator called the tunnel, when they named it. */
  display_name?: string
  is_enabled: boolean
  /** The kernel's UP and LOWER_UP flags, never the operational state. */
  is_up: boolean
  monitor_state?: string
  peer_address?: string
  addresses?: string[]
}

/**
 * What the monitor has found about one destination.
 *
 * Separate from the traffic figures on purpose: traffic says a destination
 * took no connections, which is also what a destination nobody is using looks
 * like. A probe says whether anything is listening.
 */
export interface RouteDestinationHealth {
  route_destination_id: number
  route_rule_id: number
  address: string
  port: number
  monitor_port: number
  state: 'Unknown' | 'Up' | 'Down' | 'Disabled'
  monitor_state_id: number
  since?: string
  detail?: string
  last_probe_at?: string
  latency_ms?: number | null
  consecutive_failures: number
  consecutive_successes: number
  /** The monitor has taken it out of the rotation, which only failover does. */
  is_suppressed: boolean
  mode: 'report' | 'failover'
  interval_seconds: number
}

export interface RouteDestinationHealthResponse {
  route_rule_id: number
  destinations: RouteDestinationHealth[]
  /** False on a panel built without the monitor, where nothing is probed. */
  monitoring: boolean
}

export interface RouteHealth {
  route_rule_id: number
  state: RouteHealthState
  detail: string
  /** Whether the rule's rules are in the kernel now. */
  installed: boolean
  tunnel?: RouteTunnelHealth
}

/**
 * One rule's live accounting.
 *
 * The two sets of byte figures are never added together. The since-boot ones
 * are the kernel's own counters, zeroed by every rebuild of the ruleset; the
 * since-creation ones are the panel's, folded across those resets.
 */
export interface RouteTraffic {
  route_rule_id: number
  title: string
  at: string
  interval_seconds: number

  rx_bytes_per_second: number
  tx_bytes_per_second: number
  rx_packets_per_second: number
  tx_packets_per_second: number

  rx_bytes_since_boot: number
  tx_bytes_since_boot: number
  rx_packets_since_boot: number
  tx_packets_since_boot: number

  rx_bytes_since_creation: number
  tx_bytes_since_creation: number
  rx_packets_since_creation: number
  tx_packets_since_creation: number

  active_connections: number
  new_connections_per_second: number

  reset_detected: boolean
}

/** One entry of the in-memory ring buffer, for the sparklines. */
export interface RouteTrafficPoint {
  at: string
  interval_seconds: number
  rx_bytes: number
  tx_bytes: number
  rx_bytes_per_second: number
  tx_bytes_per_second: number
  active_connections: number
}

/** One stored aggregate bucket, holding what moved in that interval. */
export interface RouteTrafficSample {
  route_rule_id: number
  bucket_start_date: string
  rx_bytes: number
  tx_bytes: number
  rx_packets: number
  tx_packets: number
  active_connections: number
  new_connections: number
}

export interface RouteTrafficSummary {
  routes: number
  rx_bytes_per_second: number
  tx_bytes_per_second: number
  rx_bytes_since_creation: number
  tx_bytes_since_creation: number
  active_connections: number
  at: string
}

export interface RouteResponse {
  route: RouteRule
  health: RouteHealth
  traffic?: RouteTraffic
}

export interface RouteListResponse {
  routes: RouteResponse[]
  total: number
  limit: number
  offset: number
  /** Explains the two sets of byte figures wherever they are returned. */
  note: string
}

export interface RulePayloadPart {
  kind: string
  path: string
  text: string
  argv: string[]
}

export interface RulePayload {
  backend: string
  parts: RulePayloadPart[]
  assertions?: { description: string; check: string[]; install: string[] }[]
}

export interface RoutePlanStep {
  kind: string
  description: string
  argv?: string[]
  path?: string
  content?: string
  unit?: string
  payload?: RulePayload
  tolerate?: boolean
}

export interface RoutePlannedFile {
  kind: string
  path: string
  content: string
}

export interface RoutePlan {
  operation: string
  route_rule_id?: number
  title?: string
  backend: string
  steps: RoutePlanStep[]
  rollback: RoutePlanStep[]
  files: RoutePlannedFile[]
  affected_route_rule_ids?: number[]
  warnings?: ValidationWarning[]
  verification?: string[]
}

export interface RouteVerifyReport {
  ok: boolean
  checks: VerifyCheck[]
  failures?: string[]
  backend?: string
  rule_count: number
}

export interface RouteResultResponse {
  route: RouteRule
  plan: RoutePlan
  verification: RouteVerifyReport
  warnings: Warning[]
}

export interface RouteActionResponse {
  action: string
  route: RouteRule
  plan: RoutePlan
  verification: RouteVerifyReport
  warnings: Warning[]
}

export interface RoutePreviewResponse {
  plan: RoutePlan
  route: RouteRule
  /** The exact ruleset that would be submitted, rendered for reading. */
  payload: string
  warnings: Warning[]
  note: string
}

export interface RouteDeleteReport {
  route_rule_id: number
  title: string
  plan: RoutePlan
  verification: RouteVerifyReport
  /** The panel turned forwarding on and this was the last rule. An offer only. */
  forwarding_can_be_reverted: boolean
  note?: string
}

export interface RouteDuplicateResponse {
  route: RouteRule
  plan: RoutePlan
  verification: RouteVerifyReport
  warnings: Warning[]
  note: string
}

/** One live connection through a relay, as connection tracking sees it. */
export interface RouteFlow {
  protocol: string
  source_address: string
  source_port: number
  bind_address: string
  bind_port: number
  destination_address: string
  destination_port: number
  /** Empty for UDP, which has no transport state to report. */
  state?: string
  age_seconds?: number
  timeout_seconds?: number
  tx_bytes: number
  rx_bytes: number
  tx_packets: number
  rx_packets: number
  mark?: number
}

/**
 * What connection tracking shows at one destination of a load-balanced set.
 *
 * Read from the reply tuple, so it is where packets actually went rather than
 * where the rule says they should go — which is the only way to tell a
 * balancer that is spreading traffic from one that is not.
 */
export interface RouteDestinationLoad {
  address: string
  port: number
  connections: number
  /**
   * The bytes on the connections open now. A snapshot, not a total: a
   * connection that has closed took its counters out of the table with it.
   */
  rx_bytes: number
  tx_bytes: number
  /**
   * What moved between the last two readings, counted only over the flows
   * present in both. A floor on the throughput rather than an estimate above
   * it. Meaningless unless the list carries a rate interval.
   */
  rx_bytes_per_second: number
  tx_bytes_per_second: number
}

export interface RouteConnectionList {
  route_rule_id: number
  reader: string
  /** False means the table could not be read — not that nobody is using it. */
  available: boolean
  detail?: string
  connections: RouteFlow[]
  total: number
  by_source?: Record<string, number>
  /** Counted over every flow the rule has, not over the page returned above. */
  by_destination?: RouteDestinationLoad[]
  new_per_second: number
  /**
   * Whether the kernel counts bytes per connection at all. It is off by
   * default on most kernels, and with it off every flow reads zero.
   */
  byte_accounting: boolean
  /** The gap the per-destination rates were measured over. Absent means none. */
  rate_interval_seconds?: number
  checked_at: string
}

export interface RouteCounterReport {
  route_rule_id: number
  rx_bytes_since_boot: number
  tx_bytes_since_boot: number
  rx_packets_since_boot: number
  tx_packets_since_boot: number
  rx_bytes_since_creation: number
  tx_bytes_since_creation: number
  /** Whether the rule has matched anything since the ruleset was last built. */
  hit: boolean
  source: string
  note: string
  checked_at: string
}

export interface RouteReachabilityResult {
  address: string
  port: number
  protocol: string
  /** True only when something answered. */
  reachable: boolean
  /** False means the probe proves nothing either way, which UDP silence does. */
  conclusive: boolean
  latency_ms?: number
  detail: string
  error?: string
  checked_at: string
}

/**
 * One destination of a rule and what answered there.
 *
 * The rotation state rides with the probe because the same silence means
 * different things: a destination carrying traffic that does not answer is a
 * fault, and one an operator switched off, or the monitor took out, is not.
 */
export interface RouteDestinationProbe extends RouteReachabilityResult {
  in_rotation: boolean
  is_enabled: boolean
  is_suppressed: boolean
}

export interface RouteDestinationProbeResponse {
  route_rule_id: number
  destinations: RouteDestinationProbe[]
}

export interface RouteAnalyzeResult {
  route_rule_id: number
  title: string
  verdict: string
  confidence: string
  summary: string
  suggested_fix?: string[]
  evidence: Evidence[]
  /** One entry per destination, so a verdict about "the destination" is not the whole answer. */
  destinations?: RouteDestinationProbe[]
  checked_at: string
}

/**
 * One kernel parameter as it stands on this host, beside what the panel would
 * set it to.
 */
/**
 * What opening a connection across a tunnel found.
 *
 * `answered` is the whole question: a refused connection settles it as well as
 * an accepted one, because a reset could only have come back if the tunnel
 * carried the packet there and carried the answer back.
 */
export interface TcpCheckResult {
  source: string
  target: string
  port: number
  answered: boolean
  /** Something was listening. Stronger than answered, and less important. */
  accepted: boolean
  /** The far end sent a reset. Reads like a failure and is not one. */
  refused: boolean
  latency_ms?: number
  detail: string
  error?: string
  checked_at: string
}

export interface TuningReading {
  key: string
  /** 'safety' is kept set by the panel; 'throughput' is offered and applied on request. */
  group: 'safety' | 'throughput'
  title: string
  explain: string
  current: string
  recommended: string
  /** False when this kernel does not have the parameter at all. */
  available: boolean
  matches: boolean

  /** The shape of the value, which decides the control offered for editing it. */
  kind: 'number' | 'numbers' | 'choice'
  /** For a choice: the values this kernel takes, each with what picking it does. */
  choices?: { value: string; detail?: string }[]
  /** A choice whose listed values are suggestions; another may be typed. */
  open?: boolean
  min?: number
  max?: number
  /** How many numbers a multi-number value wants. */
  fields?: number
  /** What the number counts, in the operator's words. */
  unit?: string
  /** What the panel's own file sets this to. Empty when it is not keeping it. */
  desired: string
  /** The operator chose this value rather than taking the recommendation. */
  custom: boolean
  /** The panel is keeping a value the kernel does not currently hold. */
  drifted: boolean
}

export interface TuningReport {
  facts: { MemoryMB: number; Cores: number; LiveConnections: number }
  /** The panel's own tuning file is in place, so reverting means something. */
  panel_managed: boolean
  sysctl_path: string
  readings: TuningReading[]
  pending: number
  safety_pending: number
}

/** One traffic limit's standing, computed by the backend's quota checker. */
export interface QuotaStatus {
  limit_bytes: number
  /** 10 = warn only, 20 = stop when reached. */
  mode_id: number
  /** 10 = total, 20 = daily, 30 = weekly, 40 = monthly. */
  period_id: number
  /** 10 = both together, 20 = received only, 30 = sent only. */
  direction_id: number
  used_bytes: number
  used_rx_bytes: number
  used_tx_bytes: number
  period_start?: string
  /** Usage has reached the limit. */
  exhausted: boolean
  /** The panel stopped the subject because of this limit. */
  stopped: boolean
}

/** Every limit's standing, keyed by subject. */
export interface QuotaStatuses {
  tunnels: Record<string, QuotaStatus>
  rules: Record<string, QuotaStatus>
  /** Rule id → "address:port" → status. */
  destinations: Record<string, Record<string, QuotaStatus>>
}

export const TrafficLimitMode = { Warn: 10, Enforce: 20 } as const
export const TrafficPeriod = { Total: 10, Daily: 20, Weekly: 30, Monthly: 40 } as const
export const TrafficDirection = { Both: 10, Rx: 20, Tx: 30 } as const

export interface ForwardingStatus {
  ipv4_forwarding: boolean
  ipv6_forwarding: boolean
  /** Whether the kernel counts the bytes on every tracked connection. */
  byte_accounting: boolean
  panel_managed: boolean
  sysctl_path: string
  previous_values?: Record<string, string>
  can_revert: boolean
  conntrack_count: number
  conntrack_max: number
  conntrack_usage_percent: number
  backend?: string
  namespace?: string
  warnings?: ValidationWarning[]
}

export interface ForeignRule {
  table: string
  chain: string
  text: string
  protocol?: string
  address?: string
  port?: number
  port_end?: number
  manager?: string
}

export interface ForwardingResponse {
  forwarding: ForwardingStatus
  warnings: Warning[]
  backend: Record<string, unknown>
  foreign: {
    readable: boolean
    detail?: string
    managers?: string[]
    rules?: ForeignRule[]
    total?: number
  }
}

/** A forwarding rule that relays over a tunnel, for the tunnel detail page. */
export interface DependentRoute {
  route_rule_id: number
  title: string
  protocol: string
  bind: string
  destination: string
  is_enabled: boolean
}

export interface TunnelRoutesResponse {
  tunnel_id: number
  interface: string
  /** What a new rule's destination is prefilled with. */
  peer_address: string
  routes: DependentRoute[]
  total: number
  note: string
}

/**
 * The create/update body.
 *
 * Every field is optional: on create what is absent takes its default from the
 * `routes.*` settings, and on update what is absent keeps the value the rule
 * already has.
 */
export interface RouteInput {
  route_rule_id?: number
  route_rule_title?: string
  description?: string
  route_protocol_id?: number
  address_family_id?: number
  bind_address?: string
  bind_port?: number
  bind_port_range_end?: number
  bind_interface?: string
  destination_address?: string
  destination_port?: number
  destination_port_range_end?: number
  nat_mode_id?: number
  snat_address?: string
  load_balance_mode_id?: number
  tunnel_id?: number | null
  is_clamp_mss_to_pmtu?: boolean
  is_include_local_originated?: boolean
  is_logging_enabled?: boolean
  fwmark?: number | null
  max_connections_per_source?: number | null
  connection_rate_limit?: number | null
  is_monitor_enabled?: boolean | null
  monitor_mode_id?: number | null
  monitor_interval_seconds?: number | null
  monitor_timeout_seconds?: number | null
  monitor_failure_threshold?: number | null
  monitor_recovery_threshold?: number | null
  is_enabled?: boolean
  sort_order?: number
  destinations?: RouteDestinationInput[]
  allowed_sources?: RouteAllowedSourceInput[]
  force?: boolean
}

export interface RouteDestinationInput {
  route_destination_id?: number
  address: string
  port: number
  port_range_end?: number
  weight?: number
  is_enabled: boolean
  sort_order?: number
  /** Null clears an override and goes back to inheriting the rule's. */
  is_monitor_enabled?: boolean | null
  monitor_port?: number | null
  monitor_interval_seconds?: number | null
  monitor_timeout_seconds?: number | null
  monitor_failure_threshold?: number | null
  monitor_recovery_threshold?: number | null
}

export interface RouteAllowedSourceInput {
  route_allowed_source_id?: number
  cidr: string
  description?: string
}

/**
 * Where the panel serves itself: GET /system/address.
 *
 * `web_path` is always present and may be the empty string, which means the
 * panel is served at the root. It is deliberately not optional — an absent
 * field and an empty one would be indistinguishable to a caller, and this is a
 * configuration with a meaning rather than a value that might be missing.
 */
export interface PanelAddress {
  bind_host: string
  port: number
  /** Empty means the server chooses a certificate name or bind address. */
  public_host: string
  /** The host used in the URL reported to the operator. */
  url_host: string
  certificate_hosts: string[]
  web_path: string
  base_path: string
  url: string
  tls_enabled: boolean
  http_enabled: boolean
  tls_cert_file: string
  tls_key_file: string
  tls_certificate_expiry?: {
    expires_at: string
    days_remaining: number
    expired: boolean
  }
  tls_certificate_expiry_error?: boolean
  sources: { port: string; web_path: string }
  /** Present only when the configured port could not be bound. */
  fallback?: {
    wanted_port: number
    serving_port: number
    reason: string
    at: string
  }
  can_apply: boolean
  cannot_apply_why?: string
  protected_ports: { port: number; reason: string; process?: string }[]
  env_file: {
    path: string
    port: number
    web_path: string
    disagrees: boolean
  }
}

/**
 * The answer to POST /system/address, which arrives before the restart it
 * describes. Everything the operator needs in order to find the panel again is
 * in here, because the connection that carried it is about to close.
 */
export interface PanelAddressChange {
  url: string
  previous_url: string
  port: number
  web_path: string
  tls_enabled: boolean
  http_enabled: boolean
  health_url: string
  restarting: boolean
  automatic_redirect: boolean
  /** False when the change moves the cookie path, so signing in again is expected. */
  session_survives: boolean
  detail: string
}
