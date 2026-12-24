import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { cleanup, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import type { ReactNode } from 'react'

import type { PanelAddress } from '@/lib/types'
import { PreferencesProvider } from '@/providers/PreferencesProvider'

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api')
  return { ...actual, api: { ...actual.api, get: vi.fn() } }
})

const { api } = await import('@/lib/api')
const { CertificateExpiryCard } = await import('./CertificateExpiryCard')

function address(expiry?: PanelAddress['tls_certificate_expiry'], error = false): PanelAddress {
  return {
    bind_host: '127.0.0.1',
    port: 8443,
    public_host: 'panel.example.test',
    url_host: 'panel.example.test',
    certificate_hosts: ['panel.example.test'],
    web_path: '',
    base_path: '/',
    url: 'https://panel.example.test:8443/',
    tls_enabled: true,
    http_enabled: true,
    tls_cert_file: '/etc/ssl/cert.pem',
    tls_key_file: '/etc/ssl/key.pem',
    tls_certificate_expiry: expiry,
    tls_certificate_expiry_error: error,
    sources: { port: 'database', web_path: 'database' },
    can_apply: true,
    protected_ports: [],
    env_file: { path: '/etc/gre-panel.env', port: 8443, web_path: '', disagrees: false },
  }
}

function wrap(children: ReactNode, client: QueryClient) {
  return (
    <QueryClientProvider client={client}>
      <PreferencesProvider authenticated={false}>
        <MemoryRouter>{children}</MemoryRouter>
      </PreferencesProvider>
    </QueryClientProvider>
  )
}

beforeEach(() => {
  vi.mocked(api.get).mockResolvedValue(
    address({ expires_at: '2026-12-30T12:00:00Z', days_remaining: 9, expired: false }) as never,
  )
})

afterEach(() => {
  cleanup()
  vi.clearAllMocks()
})

describe('CertificateExpiryCard', () => {
  it('warns when the certificate expires within thirty days and links to settings', async () => {
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(wrap(<CertificateExpiryCard />, client))

    expect(await screen.findByRole('alert')).toBeTruthy()
    expect(screen.getByText(/expires soon|expires in|expires/i)).toBeTruthy()
    expect(screen.getByRole('link', { name: /certificate settings/i }).getAttribute('href')).toBe(
      '/settings#settings-address',
    )
  })

  it('does not warn when the certificate has more than thirty days left', async () => {
    vi.mocked(api.get).mockResolvedValue(
      address({ expires_at: '2027-12-30T12:00:00Z', days_remaining: 374, expired: false }) as never,
    )
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(wrap(<CertificateExpiryCard />, client))

    await waitFor(() => expect(client.getQueryState(['system', 'address'])?.status).toBe('success'))
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('announces certificate inspection failures instead of silently omitting status', async () => {
    vi.mocked(api.get).mockResolvedValue(address(undefined, true) as never)
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(wrap(<CertificateExpiryCard />, client))

    expect(await screen.findByText(/could not be inspected/i)).toBeTruthy()
  })
})
