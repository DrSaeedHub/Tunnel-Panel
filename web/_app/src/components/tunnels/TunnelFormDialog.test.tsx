import { afterEach, describe, expect, it, vi } from 'vitest'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import type { ReactNode } from 'react'

import { PreferencesProvider } from '@/providers/PreferencesProvider'
import { ToastProvider } from '@/providers/ToastProvider'
import { TooltipProvider } from '@/components/ui/overlay'
import { TunnelSide, TunnelType } from '@/lib/types'
import { defaultsFrom, MAX_ERSPAN_HARDWARE_ID, MAX_ERSPAN_INDEX, MAX_ERSPAN_KEY } from './tunnelForm/model'

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api')
  return {
    ...actual,
    api: { get: vi.fn(), post: vi.fn(), patch: vi.fn(), put: vi.fn(), delete: vi.fn() },
  }
})

const { nextGreKeys, randomGreKey, resetTypeSpecificFields, toPatch, TunnelFormDialog } =
  await import('./TunnelFormDialog')
const { TypeSpecificFields } = await import('./tunnelForm/TypeSpecificFields')

afterEach(() => {
  cleanup()
  vi.clearAllMocks()
})

function wrapDialog(children: ReactNode) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return (
    <QueryClientProvider client={client}>
      <PreferencesProvider authenticated={false}>
        <ToastProvider>{children}</ToastProvider>
      </PreferencesProvider>
    </QueryClientProvider>
  )
}

// The regression these cover is the one a pairing code exists to prevent.
//
// A code carries the addresses the far end already committed to, and it carries
// the pool they came from. The form read the pool, decided the addressing was
// "automatic", and sent the pool without the addresses — so this end allocated
// a subnet of its own. Both ends came up, reported themselves healthy, and
// carried nothing, which is exactly the mismatch the code removes the
// opportunity for.

function form(overrides: Record<string, unknown> = {}) {
  return {
    tunnel_type_id: 1,
    tunnel_side_id: TunnelSide.B,
    persistence_type_id: 1,
    local_endpoint: '203.0.113.10',
    remote_endpoint: '198.51.100.20',
    ttl: 64,
    tos: 'inherit',
    mtu: 1397,
    ikey: null,
    okey: null,
    has_input_checksum: false,
    has_output_checksum: false,
    has_input_sequence: false,
    has_output_sequence: false,
    is_path_mtu_discovery: false,
    is_ignore_df: false,
    is_enabled: true,
    address_pool_id: 1,
    tunnel_number: 2,
    addresses: [
      { address: '172.17.2.2', prefix_length: 30, peer_address: '172.17.2.1', is_primary: true },
    ],
    ...overrides,
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
  } as any
}

describe('toPatch', () => {
  it('keeps the addresses a pairing code carried, pool and all', () => {
    const patch = toPatch(form(), false)

    expect(patch.addresses).toEqual([
      { address: '172.17.2.2', prefix_length: 30, peer_address: '172.17.2.1', is_primary: true },
    ])
    // The pool is kept too: dropping it would leave this end's allocator free
    // to hand the same subnet to another tunnel later.
    expect(patch.address_pool_id).toBe(1)
  })

  it('does not send the stored tunnel number, which would pin a changed pool to the old slot', () => {
    expect(toPatch(form(), false).tunnel_number).toBeUndefined()
  })

  it('sends an explicit empty list so a pool change allocates a fresh subnet', () => {
    const patch = toPatch(form({ addresses: [], tunnel_number: null }), false)

    expect(patch.addresses).toEqual([])
    expect(patch.tunnel_number).toBeUndefined()
    expect(patch.address_pool_id).toBe(1)
  })

  it('clears the pool when the operator addresses by hand', () => {
    const patch = toPatch(form(), true)

    expect(patch.address_pool_id).toBeNull()
    expect(patch.addresses).toHaveLength(1)
  })

  it('drops a half-typed address rather than sending it', () => {
    const patch = toPatch(
      form({ addresses: [{ address: '', prefix_length: 30, is_primary: true }] }),
      false,
    )
    expect(patch.addresses).toEqual([])
  })

  it('treats ERSPAN as a GRE-keyed type', () => {
    const patch = toPatch(form({ tunnel_type_id: TunnelType.ERSPAN, ikey: 7, okey: 7 }), false)

    expect(patch.ikey).toBe(7)
    expect(patch.okey).toBe(7)
  })

  it('sends the advanced limits the form edits', () => {
    const patch = toPatch(
      form({
        tunnel_type_id: TunnelType.IP6GRE,
        hop_limit: 64,
        encap_limit: 4,
        fwmark: 7,
        tx_queue_length: 2048,
        traffic_class: '0x10',
        flow_label: '0x1f',
      }),
      false,
    )

    expect(patch).toMatchObject({
      hop_limit: 64,
      encap_limit: 4,
      fwmark: 7,
      tx_queue_length: 2048,
      traffic_class: '0x10',
      flow_label: '0x1f',
    })
  })

  it('clears the IPv6-only fields when the tunnel is not IPv6', () => {
    const patch = toPatch(
      form({
        tunnel_type_id: TunnelType.GRE,
        hop_limit: 64,
        encap_limit: 4,
        traffic_class: '0x10',
        flow_label: '0x1f',
      }),
      false,
    )

    expect(patch).toMatchObject({
      hop_limit: null,
      encap_limit: null,
      traffic_class: '',
      flow_label: '',
    })
  })

  it('always sends bind_device, so clearing it actually clears it', () => {
    expect(toPatch(form({ bind_device: '' }), false).bind_device).toBe('')
    expect(toPatch(form({ bind_device: 'eth0' }), false).bind_device).toBe('eth0')
  })

  it('keeps an asymmetric key pair rather than mirroring it', () => {
    const patch = toPatch(form({ tunnel_type_id: TunnelType.GRE, ikey: 111, okey: 222 }), false)

    expect(patch.ikey).toBe(111)
    expect(patch.okey).toBe(222)
  })
})

describe('resetting type-specific fields', () => {
  it('clears ERSPAN fields when the type changes away from ERSPAN', () => {
    const next = resetTypeSpecificFields(
      form({
        tunnel_type_id: TunnelType.ERSPAN,
        erspan_version: 2,
        erspan_index: 4,
        erspan_direction: 'egress',
        erspan_hardware_id: 7,
        bareudp_port: 4789,
      }),
      TunnelType.GRE,
    )

    expect(next.erspan_version).toBeNull()
    expect(next.erspan_index).toBeNull()
    expect(next.erspan_direction).toBe('')
    expect(next.erspan_hardware_id).toBeNull()
    expect(next.bareudp_port).toBeNull()
  })

  describe('ERSPAN form bounds', () => {
    it('matches the kernel-supported index and hardware identifier ranges', () => {
      const form = { ...defaultsFrom({}), tunnel_type_id: TunnelType.ERSPAN }
      render(
        wrapDialog(
          <TypeSpecificFields form={form} set={() => undefined} fieldErrors={{}} />,
        ),
      )

      expect(screen.getByLabelText('ERSPAN index')).toHaveAttribute('max', String(MAX_ERSPAN_INDEX))
      expect(screen.getByLabelText('ERSPAN hardware identifier')).toHaveAttribute(
        'max',
        String(MAX_ERSPAN_HARDWARE_ID),
      )
    })
  })

  it('keeps the fields that belong to the type being selected', () => {
    const next = resetTypeSpecificFields(
      form({ tunnel_type_id: TunnelType.GRE, bareudp_port: 4789 }),
      TunnelType.BAREUDP,
    )

    expect(next.bareudp_port).toBe(4789)
  })

  it('redraws a 32-bit key that ERSPAN cannot carry', () => {
    const next = resetTypeSpecificFields(
      form({ tunnel_type_id: TunnelType.GRE, ikey: 424242, okey: 424242 }),
      TunnelType.ERSPAN,
    )

    expect(next.ikey).toBeGreaterThanOrEqual(0)
    expect(next.ikey).toBeLessThanOrEqual(MAX_ERSPAN_KEY)
    expect(next.okey).toBe(next.ikey)
  })

  it('moves both keys together only while they are equal', () => {
    expect(nextGreKeys({ ikey: 1, okey: 1 }, 'ikey', 5)).toEqual({ ikey: 5, okey: 5 })
    expect(nextGreKeys({ ikey: 1, okey: 1 }, 'okey', 5)).toEqual({ ikey: 5, okey: 5 })
    expect(nextGreKeys({ ikey: 1, okey: 2 }, 'ikey', 5)).toEqual({ ikey: 5, okey: 2 })
    expect(nextGreKeys({ ikey: 1, okey: 2 }, 'okey', 5)).toEqual({ ikey: 1, okey: 5 })
  })
})

/**
 * The GRE key a new tunnel starts with.
 *
 * It used to come from a setting, which meant every tunnel on a server started
 * with the same one. The kernel tells two tunnels between the same pair of
 * endpoints apart by their keys, so a shared default is a collision waiting for
 * the second tunnel -- and one an operator has no reason to suspect, because
 * they never touched the number.
 */
describe('the GRE key a new tunnel starts with', () => {
  it('is drawn fresh rather than being the same one every time', () => {
    const drawn = new Set<number>()
    for (let i = 0; i < 50; i++) drawn.add(randomGreKey())
    // Fifty draws from a 32-bit space collide with vanishing probability, so
    // anything but a large set here means it is not really being drawn.
    expect(drawn.size).toBeGreaterThan(45)
  })

  it('creates fresh defaults only for tunnel types that carry GRE keys', () => {
    const first = defaultsFrom({ 'tunnel.default_type': TunnelType.GRE })
    const second = defaultsFrom({ 'tunnel.default_type': TunnelType.GRE })
    expect(first.ikey).toBeGreaterThan(0)
    expect(first.ikey).toBe(first.okey)
    expect(second.ikey).not.toBe(first.ikey)

    const ipip = defaultsFrom({ 'tunnel.default_type': TunnelType.IPIP })
    expect(ipip.ikey).toBeNull()
    expect(ipip.okey).toBeNull()
  })

  it('never returns zero, which the kernel reads as no key at all', () => {
    for (let i = 0; i < 200; i++) expect(randomGreKey()).not.toBe(0)
  })

  it('avoids the keys the server is already using', () => {
    // Every value but one is taken, so the only legal answer is that one.
    const used = new Set<number>()
    const free = 4242
    let call = 0
    // The first few draws land on taken keys; the generator has to keep going
    // rather than return one of them or give up.
    vi.spyOn(crypto, 'getRandomValues').mockImplementation(((array: Uint32Array) => {
      array[0] = call++ < 3 ? 6 : free - 1
      return array
    }) as never)
    used.add(7)

    expect(randomGreKey(used)).toBe(free)
    vi.mocked(crypto.getRandomValues).mockRestore()
  })

  it('draws an ERSPAN key inside its ten-bit range', () => {
    for (let i = 0; i < 200; i++) {
      const key = randomGreKey(new Set<number>(), MAX_ERSPAN_KEY)
      expect(key).toBeGreaterThanOrEqual(1)
      expect(key).toBeLessThanOrEqual(MAX_ERSPAN_KEY)
    }
  })

  it('does not reuse a key when every value in a range is taken', () => {
    const used = new Set(Array.from({ length: MAX_ERSPAN_KEY }, (_, index) => index + 1))
    expect(() => randomGreKey(used, MAX_ERSPAN_KEY)).toThrow(/no unused GRE keys/i)
  })

  it('does not leave a GRE tunnel keyless when switching from a non-GRE type', () => {
    const next = resetTypeSpecificFields(
      form({ tunnel_type_id: TunnelType.IPIP, ikey: null, okey: null }),
      TunnelType.IP6GRE,
    )

    expect(next.ikey).toBeGreaterThan(0)
    expect(next.okey).toBe(next.ikey)
  })
})

/**
 * Changing a GRE key on a tunnel that already exists.
 *
 * The kernel cannot alter a key in place, so the change needs the interface
 * rebuilt, and the panel asks before doing that. It used to ask with a checkbox
 * at the foot of a long scrolling form, and disable Save until it was ticked —
 * so from the footer, where the button lives, the whole of the interaction was
 * a Save button that would not click and no stated reason. A tunnel's key could
 * not be changed at all without finding the checkbox first.
 */
describe('changing something that needs the tunnel rebuilt', () => {
  const existing = {
    tunnel_id: 7,
    tunnel_number: 2,
    interface_name: 'gre-b-2',
    display_name: null,
    tunnel_type_id: 1,
    tunnel_side_id: TunnelSide.B,
    persistence_type_id: 1,
    local_endpoint: '203.0.113.10',
    remote_endpoint: '198.51.100.20',
    bind_device: null,
    ttl: 64,
    tos: 'inherit',
    mtu: 1397,
    ikey: 111111,
    okey: 111111,
    has_input_checksum: false,
    has_output_checksum: false,
    has_input_sequence: false,
    has_output_sequence: false,
    is_path_mtu_discovery: false,
    is_ignore_df: false,
    fwmark: null,
    tx_queue_length: null,
    hop_limit: null,
    encap_limit: null,
    is_enabled: true,
    is_name_templated: true,
    address_pool_id: 1,
    addresses: [
      { address: '172.17.2.2', prefix_length: 30, peer_address: '172.17.2.1', is_primary: true },
    ],
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
  } as any

  function preview(overrides: Record<string, unknown> = {}) {
    return {
      plan: {
        operation: 'update',
        interface: 'gre-b-2',
        steps: [],
        rollback: [],
        files: [],
        requires_recreate: true,
        recreate_reasons: ['ikey changes from 111111 to 222222, which the kernel cannot alter on a running tunnel'],
      },
      mtu: {},
      warnings: [],
      diffs: [{ field: 'ikey', from: '111111', to: '222222', in_place: false }],
      tunnel: existing,
      ...overrides,
    }
  }

  async function openEditor(
    previewResponse: Record<string, unknown>,
    tunnelTypes: {
      tunnel_type_id: number
      title: string
      supported: boolean
      state?: 'supported' | 'unsupported' | 'unknown'
    }[] = [{ tunnel_type_id: 1, title: 'GRE', supported: true, state: 'supported' }],
  ) {
    const { api } = await import('@/lib/api')
    vi.mocked(api.get).mockImplementation(async (path: string) => {
      if (path === '/settings') return { settings: {} }
      if (path === '/system/capabilities') {
        return { tunnel_types: tunnelTypes, persistence: [] }
      }
      if (path === '/pools') return { pools: [] }
      if (path === '/tunnels') return { tunnels: [] }
      if (path === '/system/interfaces') return { interfaces: [] }
      if (path === '/tunnels/side-info') {
        return {
          summary: 'One end is A and the other is B.',
          sides: [
            { tunnel_side_id: TunnelSide.A, title: 'Side A', description: '' },
            { tunnel_side_id: TunnelSide.B, title: 'Side B', description: '' },
          ],
          identical_on_both_ends: [],
          tunnel_side_ids: { a: TunnelSide.A, b: TunnelSide.B },
        }
      }
      return undefined
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
    }) as any
    vi.mocked(api.post).mockResolvedValue(previewResponse)
    vi.mocked(api.patch).mockResolvedValue({
      tunnel: existing,
      plan: previewResponse.plan,
      verification: { ok: true, checks: [] },
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
    } as any)
    return api
  }

  it('shows unsupported tunnel types but prevents selecting them', async () => {
    await openEditor(preview(), [
      { tunnel_type_id: TunnelType.GRE, title: 'GRE', supported: true, state: 'supported' },
      { tunnel_type_id: TunnelType.ERSPAN, title: 'ERSPAN', supported: false, state: 'unsupported' },
    ])
    const tunnel = { ...existing, tunnel_type_id: TunnelType.GRE }
    render(wrapDialog(<TunnelFormDialog open onOpenChange={() => {}} tunnel={tunnel} />))

    fireEvent.click(await screen.findByRole('combobox', { name: /tunnel type/i }))
    const erspan = await screen.findByRole('option', { name: /erspan/i })
    expect(erspan).toHaveAttribute('aria-disabled', 'true')
    expect(screen.getByText(/not supported by the installed backend/i)).toBeInTheDocument()
  })

  it('lets the button be pressed and explains the rebuild instead', async () => {
    const api = await openEditor(preview())
    render(wrapDialog(<TunnelFormDialog open onOpenChange={() => {}} tunnel={existing} />))

    const save = await screen.findByRole('button', { name: /save changes/i })
    expect(save).not.toBeDisabled()
    // The form says a rebuild is coming before anything is pressed.
    await screen.findByText(/saving this rebuilds the interface/i)
    fireEvent.click(save)

    // Nothing is sent yet: the rebuild is stated first.
    expect(api.patch).not.toHaveBeenCalled()
    expect(await screen.findByText(/rebuilds the tunnel/i)).toBeInTheDocument()
    // Including the far end, which is the half of a key change the panel cannot
    // do anything about and the operator has to.
    expect(screen.getByText(/far end has to be given the same key/i)).toBeInTheDocument()
    // And the backend's own reason for the rebuild, rather than a bare claim.
    expect(screen.getByText(/cannot alter on a running tunnel/i)).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: /rebuild the tunnel/i }))
    await waitFor(() =>
      expect(api.patch).toHaveBeenCalledWith('/tunnels/7', expect.objectContaining({ confirm_recreate: true })),
    )
  })

  it('says nothing about a key when no key is changing', async () => {
    await openEditor(
      preview({
        diffs: [{ field: 'remote_endpoint', from: '198.51.100.20', to: '198.51.100.21', in_place: false }],
        plan: { ...preview().plan, recreate_reasons: ['remote_endpoint changes'] },
      }),
    )
    render(wrapDialog(<TunnelFormDialog open onOpenChange={() => {}} tunnel={existing} />))

    await screen.findByText(/saving this rebuilds the interface/i)
    fireEvent.click(screen.getByRole('button', { name: /save changes/i }))
    expect(await screen.findByText(/rebuilds the tunnel/i)).toBeInTheDocument()
    expect(screen.queryByText(/far end has to be given the same key/i)).not.toBeInTheDocument()
  })

  it('sends straight away when nothing has to be rebuilt', async () => {
    const api = await openEditor(
      preview({ plan: { ...preview().plan, requires_recreate: false, recreate_reasons: [] }, diffs: [] }),
    )
    render(wrapDialog(<TunnelFormDialog open onOpenChange={() => {}} tunnel={existing} />))

    fireEvent.click(await screen.findByRole('button', { name: /save changes/i }))
    await waitFor(() => expect(api.patch).toHaveBeenCalled())
    expect(screen.queryByText(/rebuilds the tunnel/i)).not.toBeInTheDocument()
  })
})

/**
 * Which pool a new tunnel starts on.
 *
 * A disabled pool allocates nothing -- the backend refuses it -- but the form
 * used to preselect whichever pool came first, and to trust a configured
 * default that had since been disabled. The operator was shown a greyed-out
 * pool as their selection and a create that failed for a reason the form had
 * already displayed as chosen.
 */
describe('the address pool a new tunnel starts on', () => {
  const pools = [
    {
      address_pool_id: 10,
      address_pool_title: 'Private 172.17.0.0/16',
      cidr: '172.17.0.0/16',
      prefix_length: 30,
      is_public_range: false,
      is_enabled: false,
      in_use: 10,
      capacity: { capacity: 256 },
    },
    {
      address_pool_id: 20,
      address_pool_title: 'Free private range',
      cidr: '10.250.250.0/25',
      prefix_length: 30,
      is_public_range: false,
      is_enabled: true,
      in_use: 0,
      capacity: { capacity: 32 },
    },
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
  ] as any[]

  async function openCreate(settings: Record<string, unknown>) {
    const { api } = await import('@/lib/api')
    vi.mocked(api.get).mockImplementation(async (path: string) => {
      if (path === '/settings') return { settings }
      if (path === '/system/capabilities') {
        return { tunnel_types: [{ id: 1, name: 'gre', supported: true }], persistence: [] }
      }
      if (path === '/pools') return { pools }
      if (path === '/tunnels') return { tunnels: [] }
      if (path === '/system/interfaces') return { interfaces: [] }
      if (path === '/tunnels/side-info') {
        return {
          summary: 'One end is A and the other is B.',
          sides: [
            { tunnel_side_id: TunnelSide.A, title: 'Side A', description: '' },
            { tunnel_side_id: TunnelSide.B, title: 'Side B', description: '' },
          ],
          identical_on_both_ends: [],
          tunnel_side_ids: { a: TunnelSide.A, b: TunnelSide.B },
        }
      }
      return undefined
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
    }) as any
    vi.mocked(api.post).mockResolvedValue(undefined as never)
    render(wrapDialog(<TunnelFormDialog open onOpenChange={() => {}} />))
    return screen.findByRole('combobox', { name: /address pool/i })
  }

  it('is the first enabled pool, not the first pool', async () => {
    const select = await openCreate({})
    await waitFor(() => expect(select).toHaveTextContent('10.250.250.0/25'))
    expect(select).not.toHaveTextContent('172.17.0.0/16')
  })

  it('is not a configured default that has since been disabled', async () => {
    const select = await openCreate({ 'addressing.default_pool_id': 10 })
    await waitFor(() => expect(select).toHaveTextContent('10.250.250.0/25'))
    expect(select).not.toHaveTextContent('172.17.0.0/16')
  })
})

/**
 * Importing a pairing code whose pool this server does not have.
 *
 * Pool ids are rows in one server's database. A code from a host whose pool was
 * its row 41 filled the form in with "address pool 41" and stopped there, on a
 * value the operator never chose and could not correct from the form. The
 * addresses were in the code all along.
 */
describe('a pairing code naming a pool this server does not have', () => {
  const prefill = {
    tunnel_type_id: 1,
    tunnel_side_id: TunnelSide.B,
    persistence_type_id: 1,
    interface_name: 'gre-b-2',
    local_endpoint: '139.162.153.171',
    remote_endpoint: '85.9.105.13',
    ttl: 255,
    tos: 'inherit',
    mtu: 1472,
    ikey: 4242,
    okey: 4242,
    is_enabled: true,
    address_pool_id: null,
    addresses: [
      { address: '10.250.250.2', prefix_length: 30, peer_address: '10.250.250.1', is_primary: true },
    ],
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
  } as any

  const hint = {
    cidr: '10.250.250.0/25',
    address_pool_title: 'Free private range',
    prefix_length: 30,
    status: 'missing' as const,
  }

  async function openImported(hintOverride?: Record<string, unknown>, pools: unknown[] = []) {
    const { api } = await import('@/lib/api')
    vi.mocked(api.get).mockImplementation(async (path: string) => {
      if (path === '/settings') return { settings: {} }
      if (path === '/system/capabilities') {
        return { tunnel_types: [{ id: 1, name: 'gre', supported: true }], persistence: [] }
      }
      if (path === '/pools') return { pools }
      if (path === '/tunnels') return { tunnels: [] }
      if (path === '/system/interfaces') return { interfaces: [] }
      if (path === '/tunnels/side-info') {
        return {
          summary: 'One end is A and the other is B.',
          sides: [
            { tunnel_side_id: TunnelSide.A, title: 'Side A', description: '' },
            { tunnel_side_id: TunnelSide.B, title: 'Side B', description: '' },
          ],
          identical_on_both_ends: [],
          tunnel_side_ids: { a: TunnelSide.A, b: TunnelSide.B },
        }
      }
      return undefined
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
    }) as any
    render(
      wrapDialog(
        <TunnelFormDialog
          open
          onOpenChange={() => {}}
          initial={prefill}
          // eslint-disable-next-line @typescript-eslint/no-explicit-any
          initialPool={{ ...hint, ...hintOverride } as any}
        />,
      ),
    )
    return api
  }

  it('keeps the addresses the code carried instead of blocking on the pool', async () => {
    await openImported()

    // The addresses are in the form, ready to be created as they are.
    expect(await screen.findByDisplayValue('10.250.250.2')).toBeInTheDocument()
    expect(screen.getByDisplayValue('10.250.250.1')).toBeInTheDocument()
    expect(screen.getByText(/no pool for/i)).toBeInTheDocument()
  })

  it('offers to create the same pool here, and moves the tunnel onto it', async () => {
    const api = await openImported()
    vi.mocked(api.post).mockImplementation(async (path: string) => {
      if (path === '/pools') return { address_pool_id: 77 }
      return { plan: { steps: [], rollback: [], files: [] }, mtu: {}, warnings: [], diffs: [] }
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
    }) as any

    fireEvent.click(await screen.findByRole('button', { name: /create this pool here/i }))

    await waitFor(() =>
      expect(api.post).toHaveBeenCalledWith('/pools', {
        address_pool_title: 'Free private range',
        cidr: '10.250.250.0/25',
        prefix_length: 30,
        is_enabled: true,
      }),
    )
  })

  it('offers to enable the pool when this server has the range, switched off', async () => {
    const api = await openImported({ status: 'disabled', address_pool_id: 9 }, [
      {
        address_pool_id: 9,
        address_pool_title: 'Free private range',
        cidr: '10.250.250.0/25',
        prefix_length: 30,
        description: '',
        is_public_range: false,
        is_enabled: false,
        in_use: 0,
        capacity: { capacity: 32 },
      },
    ])
    vi.mocked(api.put).mockResolvedValue({ address_pool_id: 9 } as never)

    fireEvent.click(await screen.findByRole('button', { name: /enable this pool/i }))

    await waitFor(() => expect(api.put).toHaveBeenCalledWith('/pools/9', expect.objectContaining({
      cidr: '10.250.250.0/25', is_enabled: true,
    })))
  })

  it('says nothing when this server already has the pool enabled', async () => {
    await openImported({ status: 'matched', address_pool_id: 9 }, [
      {
        address_pool_id: 9,
        address_pool_title: 'Free private range',
        cidr: '10.250.250.0/25',
        prefix_length: 30,
        description: '',
        is_public_range: false,
        is_enabled: true,
        in_use: 0,
        capacity: { capacity: 32 },
      },
    ])

    await screen.findByRole('button', { name: /create tunnel/i })
    expect(screen.queryByRole('button', { name: /create this pool here/i })).not.toBeInTheDocument()
    expect(screen.queryByText(/no pool for/i)).not.toBeInTheDocument()
  })
})

/** An existing tunnel and the endpoints the editor reads, for the tests below. */
function editorFixture() {
  const tunnel = {
    tunnel_id: 9,
    tunnel_number: 3,
    interface_name: 'gre-a-3',
    display_name: null,
    tunnel_type_id: 1,
    tunnel_side_id: TunnelSide.A,
    persistence_type_id: 1,
    local_endpoint: '203.0.113.10',
    remote_endpoint: '198.51.100.20',
    bind_device: null,
    ttl: 255,
    tos: 'inherit',
    mtu: 1472,
    ikey: 5150,
    okey: 5150,
    has_input_checksum: false,
    has_output_checksum: false,
    has_input_sequence: false,
    has_output_sequence: false,
    is_path_mtu_discovery: false,
    is_ignore_df: false,
    fwmark: null,
    tx_queue_length: null,
    hop_limit: null,
    encap_limit: null,
    is_enabled: true,
    address_pool_id: 1,
    addresses: [
      { address: '172.17.3.1', prefix_length: 30, peer_address: '172.17.3.2', is_primary: true },
    ],
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
  } as any

  const preview = {
    plan: { operation: 'update', interface: 'gre-a-3', steps: [], rollback: [], files: [], requires_recreate: false },
    // The wire shape of MtuAdvice, from internal/validate/mtu.go.
    mtu: {
      requested: 1472,
      overhead: 28,
      underlay_mtu: 1500,
      underlay_device: 'eth0',
      recommended: 1472,
      matches: true,
      breakdown: [
        { name: 'outer IPv4 header', bytes: 20 },
        { name: 'GRE base header', bytes: 4 },
        { name: 'GRE key', bytes: 4 },
      ],
    },
    warnings: [],
    diffs: [],
    tunnel,
  }

  return { tunnel, preview }
}

async function mockEditorApi(preview: unknown) {
  const { api } = await import('@/lib/api')
  vi.mocked(api.get).mockImplementation(async (path: string) => {
    if (path === '/settings') return { settings: {} }
    if (path === '/system/capabilities') {
      return { tunnel_types: [{ id: 1, name: 'gre', supported: true }], persistence: [] }
    }
    if (path === '/pools') return { pools: [] }
    if (path === '/tunnels') return { tunnels: [] }
    if (path === '/system/interfaces') return { interfaces: [] }
    if (path === '/tunnels/side-info') {
      return {
        summary: 'One end is A and the other is B.',
        sides: [],
        identical_on_both_ends: [],
        tunnel_side_ids: { a: TunnelSide.A, b: TunnelSide.B },
      }
    }
    if (path === '/quota') return { tunnels: [], routes: [], destinations: [] }
    return {}
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
  }) as any
  vi.mocked(api.post).mockResolvedValue(preview as never)
  return api
}

/**
 * The overhead breakdown beside the MTU field.
 *
 * The backend sends each term as {name, bytes}. The type said {label, detail},
 * so the tooltip printed ": 20 B" once per term -- a list of sizes with nothing
 * to say what any of them was the size of.
 */
describe('the MTU overhead breakdown', () => {
  it('names every term, in the operator language, with its size', async () => {
    // The tooltip positions itself with a ResizeObserver, which jsdom lacks.
    vi.stubGlobal(
      'ResizeObserver',
      class {
        observe() {}
        unobserve() {}
        disconnect() {}
      },
    )
    const { tunnel, preview } = editorFixture()
    await mockEditorApi(preview)
    render(
      wrapDialog(
        <TooltipProvider>
          <TunnelFormDialog open onOpenChange={() => {}} tunnel={tunnel} />
        </TooltipProvider>,
      ),
    )

    // The MTU field lives in the Advanced panel.
    fireEvent.click(await screen.findByRole('button', { name: /^advanced$/i }))
    const info = await screen.findByRole('button', { name: /overhead breakdown/i })
    fireEvent.focus(info)

    expect((await screen.findAllByText('Outer IPv4 header: 20 bytes')).length).toBeGreaterThan(0)
    expect(screen.getAllByText('GRE base header: 4 bytes').length).toBeGreaterThan(0)
    expect(screen.getAllByText('GRE key: 4 bytes').length).toBeGreaterThan(0)
    expect(screen.queryByText(/^: \d+/)).not.toBeInTheDocument()
    vi.unstubAllGlobals()
  })
})

/**
 * A refusal that names a field this form has no input for.
 *
 * The banner used to be hidden whenever the backend returned any field error,
 * on the assumption that each would appear under its input. Some cannot: the
 * side, the tunnel number and the monitoring overrides have no error slot on
 * this form. A save refused for one of those did nothing visible at all.
 */
describe('a refusal naming a field the form does not show', () => {
  it('says it in the banner, labelled, and still puts the rest under their fields', async () => {
    const { tunnel, preview } = editorFixture()
    const api = await mockEditorApi(preview)
    const { ApiError } = await import('@/lib/api')
    vi.mocked(api.patch).mockRejectedValue(
      new ApiError(422, {
        code: 'VALIDATION_FAILED',
        message: 'The tunnel was not accepted.',
        field: '',
        details: {
          fields: [
            { field: 'tunnel_number', code: 'TUNNEL_NUMBER_TAKEN', message: 'Tunnel number 3 is taken by gre-a-9.' },
            {
              field: 'monitor_interval_seconds',
              code: 'OUT_OF_RANGE',
              message: 'The probe interval must be at least one second.',
            },
            { field: 'ttl', code: 'OUT_OF_RANGE', message: 'The TTL must be between 1 and 255.' },
          ],
        },
      }),
    )

    render(wrapDialog(<TooltipProvider><TunnelFormDialog open onOpenChange={() => {}} tunnel={tunnel} /></TooltipProvider>))
    fireEvent.click(await screen.findByRole('button', { name: /save changes/i }))

    const taken = await screen.findByText('Tunnel number 3 is taken by gre-a-9.')
    const banner = taken.closest('[role="alert"]') as HTMLElement
    // Each one labelled by its field, in words.
    expect(banner).toHaveTextContent('Tunnel number: Tunnel number 3 is taken by gre-a-9.')
    expect(banner).toHaveTextContent('Interval (seconds): The probe interval must be at least one second.')
    expect(banner).not.toHaveTextContent('monitor_interval_seconds')
    // The backend's sentence keeps its own direction.
    expect(taken).toHaveAttribute('dir', 'auto')

    // The TTL has an input, so its message goes under it -- and the Advanced
    // panel it sits in is opened rather than left closed over it.
    const ttl = await screen.findByText('The TTL must be between 1 and 255.')
    expect(banner).not.toContainElement(ttl)
  })

  it('opens nothing and adds nothing when every error has a field to sit under', async () => {
    const { tunnel, preview } = editorFixture()
    const api = await mockEditorApi(preview)
    const { ApiError } = await import('@/lib/api')
    vi.mocked(api.patch).mockRejectedValue(
      new ApiError(422, {
        code: 'VALIDATION_FAILED',
        message: 'The tunnel was not accepted.',
        field: '',
        details: { fields: [{ field: 'remote_endpoint', code: 'INVALID_ADDRESS', message: 'Not an address.' }] },
      }),
    )

    render(wrapDialog(<TooltipProvider><TunnelFormDialog open onOpenChange={() => {}} tunnel={tunnel} /></TooltipProvider>))
    fireEvent.click(await screen.findByRole('button', { name: /save changes/i }))

    const message = await screen.findByText('Not an address.')
    // Under the field, and only there.
    expect(screen.getAllByText('Not an address.')).toHaveLength(1)
    expect(screen.queryByText('Some values were not accepted.')).not.toBeInTheDocument()
    expect(message).toHaveAttribute('dir', 'auto')
  })
})
