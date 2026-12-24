import { afterEach, describe, expect, it, vi } from 'vitest'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import type { ReactNode } from 'react'

import { PreferencesProvider } from '@/providers/PreferencesProvider'
import { ToastProvider } from '@/providers/ToastProvider'
import { TooltipProvider } from '@/components/ui/overlay'

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api')
  return {
    ...actual,
    api: { get: vi.fn(), post: vi.fn(), patch: vi.fn(), put: vi.fn(), delete: vi.fn() },
  }
})

const { api, ApiError } = await import('@/lib/api')
const { PoolsSection } = await import('./PoolsSection')

afterEach(() => {
  cleanup()
  vi.clearAllMocks()
})

function wrap(children: ReactNode) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } })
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

/**
 * A pool the backend refused, field by field.
 *
 * The dialog stored the ApiError itself as its map of field errors, so each
 * field looked itself up as a property of the error object -- `cidr`,
 * `prefix_length` -- found nothing, and the reason the pool was refused never
 * appeared under the field it was about.
 */
describe('the address pool dialog', () => {
  it('puts each validation message under the field it belongs to', async () => {
    vi.mocked(api.get).mockResolvedValue({ pools: [], total: 0 } as never)
    vi.mocked(api.post).mockRejectedValue(
      new ApiError(422, {
        code: 'VALIDATION_FAILED',
        message: 'The pool was not accepted.',
        field: '',
        details: {
          fields: [
            { field: 'address_pool_title', code: 'VALIDATION_FAILED', message: 'A pool needs a name.' },
            { field: 'cidr', code: 'INVALID_ADDRESS', message: '10.0.0.0/33 is not a range.' },
          ],
        },
      }),
    )

    render(wrap(<PoolsSection />))
    fireEvent.click(await screen.findByRole('button', { name: /add pool/i }))
    fireEvent.click(await screen.findByRole('button', { name: /^save$/i }))

    // Each under its own input, wired to it as its description.
    const name = await screen.findByText('A pool needs a name.')
    expect(screen.getByLabelText('Name')).toHaveAttribute('aria-describedby', name.id)
    const cidr = screen.getByText('10.0.0.0/33 is not a range.')
    expect(screen.getByLabelText('Range')).toHaveAttribute('aria-describedby', cidr.id)
    // The backend's sentence keeps its own direction inside either layout.
    expect(name).toHaveAttribute('dir', 'auto')
  })
})

/**
 * Opening the dialog must seed it from the pool it is opened on, every time:
 * an edit left in the fields belongs to the previous pool and must not leak
 * into the next one, and reopening the same pool shows its own stored values
 * again, not what the operator typed the last time and discarded.
 */
describe('seeding the pool dialog', () => {
  function pool(id: number, title: string, cidr: string) {
    return {
      address_pool_id: id,
      address_pool_title: title,
      cidr,
      prefix_length: 16,
      is_public_range: false,
      is_enabled: true,
      description: '',
      in_use: 0,
      capacity: {
        address_pool_id: id,
        scheme: 'ipv4',
        prefix_length: 16,
        capacity: 65536,
        max_tunnel_number: 16,
        is_public_range: false,
      },
    }
  }

  it('seeds from the pool on every open, and never carries edits across', async () => {
    vi.mocked(api.get).mockResolvedValue({
      pools: [pool(1, 'Alpha', '10.10.0.0/16'), pool(2, 'Beta', '10.20.0.0/16')],
      total: 2,
    } as never)

    render(wrap(<PoolsSection />))

    fireEvent.click((await screen.findAllByRole('button', { name: /edit/i }))[0])
    expect(await screen.findByLabelText('Name')).toHaveValue('Alpha')
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'Changed' } })

    fireEvent.click(screen.getByRole('button', { name: /^cancel$/i }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())

    // The second pool's values, not the previous pool's or the typed one.
    fireEvent.click(screen.getAllByRole('button', { name: /edit/i })[1])
    expect(await screen.findByLabelText('Name')).toHaveValue('Beta')
    expect(screen.getByLabelText('Range')).toHaveValue('10.20.0.0/16')

    fireEvent.click(screen.getByRole('button', { name: /^cancel$/i }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())

    // Reopening the first pool shows its stored title again.
    fireEvent.click(screen.getAllByRole('button', { name: /edit/i })[0])
    expect(await screen.findByLabelText('Name')).toHaveValue('Alpha')
    expect(screen.getByLabelText('Range')).toHaveValue('10.10.0.0/16')
  })
})
