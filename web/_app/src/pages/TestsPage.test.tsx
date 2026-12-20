import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import type { ReactNode } from 'react'

import type { TunnelResponse } from '@/lib/types'
import { ToastProvider } from '@/providers/ToastProvider'
import { PreferencesProvider } from '@/providers/PreferencesProvider'
import { TooltipProvider } from '@/components/ui/overlay'

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api')
  return {
    ...actual,
    api: { get: vi.fn(), post: vi.fn(), patch: vi.fn(), put: vi.fn(), del: vi.fn() },
  }
})

const { api } = await import('@/lib/api')
const { default: TestsPage } = await import('./TestsPage')

function entry(id: number, overrides: { enabled?: boolean; up?: boolean } = {}): TunnelResponse {
  const enabled = overrides.enabled ?? true
  const up = overrides.up ?? true
  return {
    tunnel: {
      tunnel_id: id,
      interface_name: `gre-test-${id}`,
      display_name: `Test tunnel ${id}`,
      is_enabled: enabled,
      monitor_target: null,
      addresses: [
        {
          address: `10.0.${id}.1`,
          peer_address: `10.0.${id}.2`,
          is_primary: true,
        },
      ],
    },
    observed: { exists: up, is_up: up },
  } as unknown as TunnelResponse
}

function wrap(children: ReactNode, client: QueryClient) {
  return (
    <QueryClientProvider client={client}>
      <PreferencesProvider authenticated={false}>
        <ToastProvider>
          <TooltipProvider>{children}</TooltipProvider>
        </ToastProvider>
      </PreferencesProvider>
    </QueryClientProvider>
  )
}

let client: QueryClient

beforeEach(() => {
  client = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  })
  vi.mocked(api.get).mockImplementation(async (path: string) => {
    if (path === '/settings') return { settings: {} } as never
    if (path === '/tunnels') {
      const tunnels = [entry(1), entry(2), entry(3, { enabled: false }), entry(4, { up: false })]
      return { tunnels, total: tunnels.length } as never
    }
    return {} as never
  })
  vi.mocked(api.post).mockImplementation(async (path: string) => {
    const tunnelId = path.includes('/1/') ? 1 : 2
    return {
      sent: 10,
      received: tunnelId === 1 ? 9 : 10,
      loss_percent: tunnelId === 1 ? 10 : 0,
      rtt_avg_ms: tunnelId === 1 ? 5 : 20,
      jitter_ms: tunnelId === 1 ? 1 : 4,
    } as never
  })
})

afterEach(() => {
  cleanup()
  vi.clearAllMocks()
})

describe('TestsPage', () => {
  it('tests only eligible tunnels, passes their peer target and recommends the lowest-loss path', async () => {
    render(wrap(<TestsPage />, client))

    const runButton = await screen.findByRole('button', { name: 'Test tunnels' })
    await waitFor(() => expect(runButton).toBeEnabled())
    fireEvent.click(runButton)

    expect(await screen.findByText('Best measured path')).toBeInTheDocument()
    await waitFor(() => expect(api.post).toHaveBeenCalledTimes(2))
    expect(api.post).toHaveBeenNthCalledWith(
      1,
      '/tunnels/1/diagnostics/ping-once',
      expect.objectContaining({ target: '10.0.1.2', count: 10 }),
      expect.objectContaining({ signal: expect.any(AbortSignal) }),
    )
    expect(api.post).toHaveBeenNthCalledWith(
      2,
      '/tunnels/2/diagnostics/ping-once',
      expect.objectContaining({ target: '10.0.2.2', count: 10 }),
      expect.objectContaining({ signal: expect.any(AbortSignal) }),
    )
    const recommendationCard = screen.getByText('Best measured path').closest('.ink-slab')
    if (!(recommendationCard instanceof HTMLElement)) throw new Error('the recommendation card was not rendered')
    expect(within(recommendationCard).getByText('Test tunnel 2')).toBeInTheDocument()
    expect(screen.getAllByText('Not tested')).toHaveLength(2)
  })
})
