import {
  PersistenceType,
  TunnelSide,
  TunnelType,
  type Tunnel,
  type TunnelInput,
} from '@/lib/types'

export const MAX_FWMARK = 4294967295
export const MAX_QUEUE_LENGTH = 1000000
export const MAX_HOP_LIMIT = 255
export const MAX_ENCAP_LIMIT = 255

export const IPV6_TUNNEL_TYPES: number[] = [TunnelType.IP6GRE, TunnelType.IP6GRETAP]
export const ERSPAN_TUNNEL_TYPES: number[] = [TunnelType.ERSPAN]
export const BAREUDP_TUNNEL_TYPES: number[] = [TunnelType.BAREUDP]

export const GRE_TUNNEL_TYPES: number[] = [
  TunnelType.GRE,
  TunnelType.GRETAP,
  TunnelType.IP6GRE,
  TunnelType.IP6GRETAP,
]

export function carriesGreKey(typeID: number): boolean {
  return GRE_TUNNEL_TYPES.includes(typeID)
}

export const TYPE_SPECIFIC_FIELDS = new Set([
  'hop_limit',
  'encap_limit',
  'traffic_class',
  'flow_label',
  'erspan_version',
  'erspan_index',
  'erspan_direction',
  'erspan_hardware_id',
  'bareudp_port',
  'bareudp_src_port',
  'bareudp_ethertype',
])

export const ADVANCED_FIELDS = new Set([
  'ikey',
  'okey',
  'mtu',
  'ttl',
  'tos',
  'interface_name',
  'bind_device',
  'fwmark',
  'tx_queue_length',
  'hop_limit',
  'encap_limit',
  'traffic_class',
  'flow_label',
  'erspan_version',
  'erspan_index',
  'erspan_direction',
  'erspan_hardware_id',
  'bareudp_port',
  'bareudp_src_port',
  'bareudp_ethertype',
  'persistence_type_id',
])

const TYPE_SPECIFIC_DEFAULTS: Record<string, number | string | null> = {
  hop_limit: null,
  encap_limit: null,
  traffic_class: '',
  flow_label: '',
  erspan_version: null,
  erspan_index: null,
  erspan_direction: '',
  erspan_hardware_id: null,
  bareudp_port: null,
  bareudp_src_port: null,
  bareudp_ethertype: '',
}

export function typeSpecificFieldApplies(field: string, typeID: number): boolean {
  if (
    field === 'hop_limit' ||
    field === 'encap_limit' ||
    field === 'traffic_class' ||
    field === 'flow_label'
  ) {
    return IPV6_TUNNEL_TYPES.includes(typeID)
  }
  if (field.startsWith('erspan_')) return ERSPAN_TUNNEL_TYPES.includes(typeID)
  if (field.startsWith('bareudp_')) return BAREUDP_TUNNEL_TYPES.includes(typeID)
  return true
}

export function persistenceKey(id: number): 'Systemd' | 'Networkd' | 'Runtime' {
  if (id === PersistenceType.Systemd) return 'Systemd'
  if (id === PersistenceType.Networkd) return 'Networkd'
  return 'Runtime'
}

export interface MonitorOverrides {
  monitor_interval_seconds: number | null
  monitor_timeout_seconds: number | null
  monitor_packet_size: number | null
  monitor_window_size: number | null
  monitor_degraded_loss_percent: number | null
  monitor_down_loss_percent: number | null
  monitor_degraded_rtt_ms: number | null
  monitor_state_change_samples: number | null
  monitor_target: string | null
}

export type FormState = TunnelInput & MonitorOverrides
export type FormSet = <K extends keyof FormState>(key: K, value: FormState[K]) => void

export function resetTypeSpecificFields(form: FormState, typeID: number): FormState {
  const next: FormState = { ...form, tunnel_type_id: typeID }
  for (const field of TYPE_SPECIFIC_FIELDS) {
    if (!typeSpecificFieldApplies(field, typeID)) {
      ;(next as unknown as Record<string, unknown>)[field] = TYPE_SPECIFIC_DEFAULTS[field]
    }
  }
  return next
}

export function nextGreKeys(
  current: Pick<FormState, 'ikey' | 'okey'>,
  side: 'ikey' | 'okey',
  value: number | null,
): Pick<FormState, 'ikey' | 'okey'> {
  const mirrored = current.ikey === current.okey
  if (mirrored || side === 'ikey') {
    return { ikey: value, okey: mirrored ? value : current.okey }
  }
  return { ikey: current.ikey, okey: value }
}

export function numberOf(value: unknown): number | undefined {
  return typeof value === 'number' ? value : undefined
}

export function blankOverrides(): MonitorOverrides {
  return {
    monitor_interval_seconds: null,
    monitor_timeout_seconds: null,
    monitor_packet_size: null,
    monitor_window_size: null,
    monitor_degraded_loss_percent: null,
    monitor_down_loss_percent: null,
    monitor_degraded_rtt_ms: null,
    monitor_state_change_samples: null,
    monitor_target: null,
  }
}

export function defaultsFrom(settings: Record<string, unknown>, used?: Set<number>): FormState {
  const number = (key: string, fallback: number) => numberOf(settings[key]) ?? fallback
  const boolean = (key: string, fallback: boolean) =>
    typeof settings[key] === 'boolean' ? (settings[key] as boolean) : fallback
  const text = (key: string, fallback: string) =>
    typeof settings[key] === 'string' ? (settings[key] as string) : fallback

  const defaultType = number('tunnel.default_type', TunnelType.GRE)
  const key = carriesGreKey(defaultType) ? randomGreKey(used) : null

  return {
    ...blankOverrides(),
    tunnel_type_id: defaultType,
    tunnel_side_id: TunnelSide.A,
    persistence_type_id: number('tunnel.default_persistence', PersistenceType.Systemd),
    interface_name: '',
    display_name: '',
    tunnel_number: null,
    local_endpoint: '',
    remote_endpoint: '',
    ttl: number('tunnel.default_ttl', 255),
    tos: text('tunnel.default_tos', 'inherit'),
    mtu: number('tunnel.default_mtu', 1472),
    ikey: key,
    okey: key,
    has_input_checksum: boolean('tunnel.default_csum', false),
    has_output_checksum: boolean('tunnel.default_csum', false),
    has_input_sequence: boolean('tunnel.default_seq', false),
    has_output_sequence: boolean('tunnel.default_seq', false),
    is_path_mtu_discovery: boolean('tunnel.default_pmtudisc', false),
    is_ignore_df: false,
    fwmark: null,
    tx_queue_length: null,
    hop_limit: null,
    encap_limit: null,
    traffic_class: '',
    flow_label: '',
    erspan_version: null,
    erspan_index: null,
    erspan_direction: '',
    erspan_hardware_id: null,
    bareudp_port: null,
    bareudp_src_port: null,
    bareudp_ethertype: '',
    address_pool_id: numberOf(settings['addressing.default_pool_id']) ?? null,
    addresses: [],
    is_enabled: true,
  }
}

export function formFromTunnel(tunnel: Tunnel): FormState {
  return {
    tunnel_id: tunnel.tunnel_id,
    tunnel_type_id: tunnel.tunnel_type_id,
    tunnel_side_id: tunnel.tunnel_side_id,
    persistence_type_id: tunnel.persistence_type_id,
    interface_name: tunnel.interface_name,
    display_name: tunnel.display_name ?? '',
    tunnel_number: tunnel.tunnel_number,
    local_endpoint: tunnel.local_endpoint,
    remote_endpoint: tunnel.remote_endpoint,
    bind_device: tunnel.bind_device ?? undefined,
    ttl: tunnel.ttl,
    tos: tunnel.tos,
    mtu: tunnel.mtu,
    ikey: tunnel.ikey,
    okey: tunnel.okey,
    has_input_checksum: tunnel.has_input_checksum,
    has_output_checksum: tunnel.has_output_checksum,
    has_input_sequence: tunnel.has_input_sequence,
    has_output_sequence: tunnel.has_output_sequence,
    is_path_mtu_discovery: tunnel.is_path_mtu_discovery,
    is_ignore_df: tunnel.is_ignore_df,
    fwmark: tunnel.fwmark,
    tx_queue_length: tunnel.tx_queue_length,
    hop_limit: tunnel.hop_limit,
    encap_limit: tunnel.encap_limit,
    traffic_class: tunnel.traffic_class ?? '',
    flow_label: tunnel.flow_label ?? '',
    erspan_version: tunnel.erspan_version,
    erspan_index: tunnel.erspan_index,
    erspan_direction: tunnel.erspan_direction ?? '',
    erspan_hardware_id: tunnel.erspan_hardware_id,
    bareudp_port: tunnel.bareudp_port,
    bareudp_src_port: tunnel.bareudp_src_port,
    bareudp_ethertype: tunnel.bareudp_ethertype ?? '',
    address_pool_id: tunnel.address_pool_id,
    addresses: (tunnel.addresses ?? []).map((address) => ({
      address: address.address,
      prefix_length: address.prefix_length,
      peer_address: address.peer_address ?? undefined,
      is_primary: address.is_primary,
    })),
    is_enabled: tunnel.is_enabled,
    monitor_interval_seconds: tunnel.monitor_interval_seconds,
    monitor_timeout_seconds: tunnel.monitor_timeout_seconds,
    monitor_packet_size: tunnel.monitor_packet_size,
    monitor_window_size: tunnel.monitor_window_size,
    monitor_degraded_loss_percent: tunnel.monitor_degraded_loss_percent,
    monitor_down_loss_percent: tunnel.monitor_down_loss_percent,
    monitor_degraded_rtt_ms: tunnel.monitor_degraded_rtt_ms,
    monitor_state_change_samples: tunnel.monitor_state_change_samples,
    monitor_target: tunnel.monitor_target,
  }
}

export function toPatch(form: FormState, manual: boolean): Record<string, unknown> {
  const greKey = carriesGreKey(form.tunnel_type_id)
  const ipv6 = IPV6_TUNNEL_TYPES.includes(form.tunnel_type_id)

  const patch: Record<string, unknown> = {
    tunnel_type_id: form.tunnel_type_id,
    tunnel_side_id: form.tunnel_side_id,
    persistence_type_id: form.persistence_type_id,
    local_endpoint: form.local_endpoint,
    remote_endpoint: form.remote_endpoint,
    ttl: form.ttl,
    tos: form.tos,
    mtu: form.mtu,
    ikey: greKey ? form.ikey : null,
    okey: greKey ? form.okey : null,
    has_input_checksum: form.has_input_checksum,
    has_output_checksum: form.has_output_checksum,
    has_input_sequence: form.has_input_sequence,
    has_output_sequence: form.has_output_sequence,
    is_path_mtu_discovery: form.is_path_mtu_discovery,
    is_ignore_df: form.is_ignore_df,
    is_enabled: form.is_enabled,
    fwmark: form.fwmark ?? null,
    tx_queue_length: form.tx_queue_length ?? null,
    hop_limit: ipv6 ? (form.hop_limit ?? null) : null,
    encap_limit: ipv6 ? (form.encap_limit ?? null) : null,
    traffic_class: ipv6 ? (form.traffic_class ?? '') : '',
    flow_label: ipv6 ? (form.flow_label ?? '') : '',
    erspan_version: form.erspan_version ?? null,
    erspan_index: form.erspan_index ?? null,
    erspan_direction: form.erspan_direction || '',
    erspan_hardware_id: form.erspan_hardware_id ?? null,
    bareudp_port: form.bareudp_port ?? null,
    bareudp_src_port: form.bareudp_src_port ?? null,
    bareudp_ethertype: form.bareudp_ethertype || '',
    bind_device: form.bind_device ?? '',
    display_name: form.display_name ?? '',
  }

  if (form.interface_name) patch.interface_name = form.interface_name

  if (manual) {
    patch.address_pool_id = null
    patch.addresses = form.addresses.filter((address) => address.address)
  } else {
    if (form.address_pool_id !== null) patch.address_pool_id = form.address_pool_id
    const explicit = form.addresses.filter((address) => address.address)
    if (explicit.length > 0) patch.addresses = explicit
    if (form.tunnel_number !== null && form.tunnel_number !== undefined) {
      patch.tunnel_number = form.tunnel_number
    }
  }

  patch.monitor_interval_seconds = form.monitor_interval_seconds
  patch.monitor_timeout_seconds = form.monitor_timeout_seconds
  patch.monitor_packet_size = form.monitor_packet_size
  patch.monitor_window_size = form.monitor_window_size
  patch.monitor_degraded_loss_percent = form.monitor_degraded_loss_percent
  patch.monitor_down_loss_percent = form.monitor_down_loss_percent
  patch.monitor_degraded_rtt_ms = form.monitor_degraded_rtt_ms
  patch.monitor_state_change_samples = form.monitor_state_change_samples

  return patch
}

export function randomGreKey(used: Set<number> = new Set()): number {
  const buffer = new Uint32Array(1)
  for (let attempt = 0; attempt < 32; attempt++) {
    crypto.getRandomValues(buffer)
    const value = buffer[0] === 0 ? 1 : buffer[0]
    if (!used.has(value)) return value
  }
  return buffer[0] || 1
}
