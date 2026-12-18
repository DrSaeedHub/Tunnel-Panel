// Note: these tests were not run -- the environment has no Node/npm/bun.
// They follow the vitest + testing-library style of the suite and are meant
// to be run once a Node environment is available (`npx vitest run src/pages`).
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { useState } from 'react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, cleanup, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Outlet, Route, Routes } from 'react-router-dom'

import type { useMonitorSummary } from '@/hooks/useMonitorSummary'
import type { MonitorSnapshot } from '@/lib/types'
import { PreferencesProvider } from '@/providers/PreferencesProvider'
import { ToastProvider } from '@/providers/ToastProvider'

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api')
  return {
    ...actual,
    api: { get: vi.fn(), post: vi.fn(), patch: vi.fn(), put: vi.fn(), delete: vi.fn() },
  }
})

const { api } = await import('@/lib/api')
const { default: TunnelsPage } = await import('./TunnelsPage')

afterEach(() => {
  cleanup()
  vi.clearAllMocks()
})

type MonitorContext = ReturnType<typeof useMonitorSummary>

function tunnel(id: number, name: string) {
  return {
    tunnel: {
      tunnel_id: id,
      tunnel_type_id: 10,
      tunnel_side_id: 10,
      persistence_type_id: 10,
      interface_name: name,
      display_name: null,
      tunnel_number: 1,
      local_endpoint: '203.0.113.10',
      remote_endpoint: '203.0.113.20',
      bind_device: null,
      ttl: 255,
      tos: 'inherit',
      mtu: 1472,
      ikey: null,
      okey: null,
      is_enabled: true,
      apply_status_id: 20,
      addresses: [],
      created_date: '2026-08-16T10:00:00.000Z',
      updated_date: '2026-08-16T10:00:00.000Z',
      is_deleted: false,
    },
    observed: null,
  }
}

function snapshot(id: number, monitorStateId: number): MonitorSnapshot {
  return {
    tunnel_id: id,
    interface_name: id === 1 ? 'gre-a-1' : 'gre-b-2',
    monitor_state_id: monitorStateId,
    state: monitorStateId === 40 ? 'Down' : 'Up',
    stats: {
      sent: 10,
      received: monitorStateId === 40 ? 0 : 10,
      lost: monitorStateId === 40 ? 10 : 0,
      pending: 0,
      loss_percent: monitorStateId === 40 ? 100 : 0,
      rtt_min_ms: null,
      rtt_avg_ms: null,
      rtt_max_ms: null,
      rtt_mdev_ms: null,
      jitter_ms: null,
      last_rtt_ms: null,
      last_reply_at: null,
    },
    enabled: true,
    since: '2026-08-16T10:00:00.000Z',
    updated_at: '2026-08-16T10:00:00.000Z',
  }
}

function byTunnel(states: Array<[number, number]>): MonitorContext {
  return {
    byTunnel: new Map(states.map(([id, state]) => [id, snapshot(id, state)])),
  } as unknown as MonitorContext
}

/** Mounts the page with a monitor context the test can replace, the way an SSE frame replaces the map. */
function setup(initial: MonitorContext, search = '') {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  })
  let setContext: (next: MonitorContext) => void = () => undefined

  function Host() {
    const [context, update] = useState(initial)
    setContext = update
    return (
      <MemoryRouter initialEntries={[`/tunnels${search}`]}>
        <Routes>
          <Route element={<Outlet context={context} />}>
            <Route path="/tunnels" element={<TunnelsPage />} />
          </Route>
        </Routes>
      </MemoryRouter>
    )
  }

  vi.mocked(api.get).mockImplementation(async (path: string) => {
    if (path === '/tunnels') {
      return { tunnels: [
        { tunnel_id: 1, interface_name: 'gre-a-1', tunnel_number: 1, local_endpoint: '203.0.113.10', remote_endpoint: '203.0.113.20', is_enabled: true, apply_status_id: 20, addresses: [], created_date: '2026-08-16T10:00:00.000Z', updated_date: '2026-08-16T10:00:00.000Z', is_deleted: false },
        { tunnel_id: 2, interface_name: 'gre-b-2', tunnel_number: 2, local_endpoint: '203.0.113.30', remote_endpoint: '203.0.113.40', is_enabled: true, apply_status_id: 20, addresses: [], created_date: '2026-08-16T10:00:00.000Z', updated_date: '2026-08-16T10:00:00.000Z', is_deleted: false },
      ] }
    }
    return {}
  })

  render(
    <QueryClientProvider client={client}>
      <PreferencesProvider authenticated={false}>
        <ToastProvider>
          <Host />
        </ToastProvider>
      </PreferencesProvider>
    </QueryClientProvider>,
  )
  return { refresh: (next: MonitorContext) => act(() => setContext(next)) }
}

function rowOrder() {
  return screen
    .getAllByRole('link')
    .map((link) => link.getAttribute('href'))
    .filter((href) => href?.startsWith('/tunnels/'))
}

describe('the tunnel list rows', () => {
  beforeEach(() => {
    vi.mocked(api.get).mockImplementation(async (path: string) => {
      if (path === '/tunnels') {
        return {
          tunnels: [tunnel(1, 'gre-a-1'), tunnel(2, 'gre-b-2')],
          total: 2,
        } as never
      }
      if (path === '/quota') return { quotas: [], total: 0 } as never
      return {} as never
    })
  })

  /**
   * Sorting by status reads the monitor context, so a context refresh -- a new
   * Map from the live stream -- must be able to reorder the rows. Each row
   * takes its live figures from that context directly; the order is the only
   * thing that must keep following it.
   */
  it('reorders when the monitor context moves, under a status sort', async () => {
    const view = setup(byTunnel([[1, 20], [2, 40]]), '?sort=status')

    await screen.findByText('gre-a-1')
    await waitFor(() => expect(rowOrder()).toEqual(['/tunnels/2', '/tunnels/1']))

    // Down moved to the first tunnel: worst first flips the order.
    view.refresh(byTunnel([[1, 40], [2, 20]]))

    await waitFor(() => expect(rowOrder()).toEqual(['/tunnels/1', '/tunnels/2']))
  })

  it('keeps a stable order under a name sort while monitor snapshots change', async () => {
    const view = setup(byTunnel([[1, 20], [2, 40]]))

    await screen.findByText('gre-a-1')
    await waitFor(() => expect(rowOrder()).toEqual(['/tunnels/1', '/tunnels/2']))

    // A fresh Map with the same states changes nothing about a name sort: the
    // rows' live figures ride along through the context, not through the order.
    view.refresh(byTunnel([[1, 20], [2, 40]]))

    expect(screen.getByText('gre-b-2')).toBeTruthy()
    expect(rowOrder()).toEqual(['/tunnels/1', '/tunnels/2'])
  })
})
