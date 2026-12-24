import { afterEach, describe, expect, it, vi } from 'vitest'
import { QueryClient, QueryClientProvider, type Query } from '@tanstack/react-query'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'

import i18n from '@/i18n'
import { PreferencesProvider, usePreferences } from './PreferencesProvider'

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api')
  return {
    ...actual,
    api: { get: vi.fn(), post: vi.fn(), patch: vi.fn(), put: vi.fn(), delete: vi.fn() },
  }
})

const { api } = await import('@/lib/api')

afterEach(async () => {
  cleanup()
  try {
    localStorage.clear()
  } catch {
    // Nothing stored, nothing to clear.
  }
  await i18n.changeLanguage('en')
})

function Switcher() {
  const { setLanguage } = usePreferences()
  return (
    <button type="button" onClick={() => setLanguage('fa')}>
      switch
    </button>
  )
}

/**
 * Everything the server says is said in the language the request named. A page
 * that switched language kept every sentence it had already fetched in the old
 * one -- the error under a field, the diagnosis on screen, the settings' own
 * descriptions -- until each happened to be fetched again.
 */
describe('changing the interface language', () => {
  it('fetches what the server said again, in the new language', async () => {
    const client = new QueryClient()
    const invalidate = vi.spyOn(client, 'invalidateQueries')

    render(
      <QueryClientProvider client={client}>
        <PreferencesProvider authenticated={false}>
          <Switcher />
        </PreferencesProvider>
      </QueryClientProvider>,
    )
    // Nothing is refetched just for mounting in the language already in use.
    expect(invalidate).not.toHaveBeenCalled()

    fireEvent.click(screen.getByRole('button', { name: 'switch' }))
    await waitFor(() => expect(invalidate).toHaveBeenCalledTimes(1))
    // By then the requests already carry the new language.
    expect(i18n.language).toBe('fa')

    const { predicate } = invalidate.mock.calls[0][0] as { predicate: (query: Query) => boolean }
    const query = (queryKey: unknown[]) => ({ queryKey }) as unknown as Query
    expect(predicate(query(['settings', 'schema']))).toBe(true)
    expect(predicate(query(['reconcile']))).toBe(true)
    expect(predicate(query(['tunnels', 'list']))).toBe(true)
    // The stored values carry no prose, and refetching them races the save
    // that records the new language.
    expect(predicate(query(['settings']))).toBe(false)
  })
})

function Probe() {
  const { theme, language, setTheme, setLanguage } = usePreferences()
  return (
    <div>
      <output data-testid="theme">{theme}</output>
      <output data-testid="language">{language}</output>
      <button
        type="button"
        onClick={() => {
          setTheme('dark')
          setLanguage('fa')
        }}
      >
        change both
      </button>
    </div>
  )
}

/**
 * Two settings saved in quick succession send two PUTs. Each answer is a full
 * snapshot taken after writing only the key it was asked for, so the answers
 * can carry different values for the other key -- and when the older answer
 * lands last, applying it whole handed the previous theme or language back to
 * the effect that follows the server.
 */
describe('two saved settings answering out of order', () => {
  it('keeps the newest choice when an older response lands last', async () => {
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    const deferred: Array<(value: unknown) => void> = []
    vi.mocked(api.get).mockResolvedValue({
      settings: { 'display.theme': 'light', 'display.language': 'en' },
    } as never)
    vi.mocked(api.put).mockImplementation(
      () => new Promise((resolve) => deferred.push(resolve as (value: unknown) => void)),
    )

    render(
      <QueryClientProvider client={client}>
        <PreferencesProvider authenticated>
          <Probe />
        </PreferencesProvider>
      </QueryClientProvider>,
    )
    expect(await screen.findByTestId('theme')).toHaveTextContent('system')
    expect(screen.getByTestId('language')).toHaveTextContent('en')

    fireEvent.click(screen.getByRole('button', { name: 'change both' }))
    await waitFor(() => expect(api.put).toHaveBeenCalledTimes(2))

    // The newer write -- the language -- answers first.
    deferred[1]({ settings: { 'display.theme': 'light', 'display.language': 'fa' } })
    await waitFor(() => expect(screen.getByTestId('language')).toHaveTextContent('fa'))

    // The older write -- the theme -- lands last. Its snapshot carries the
    // previous language; applying it whole must not roll the newer choice back.
    deferred[0]({ settings: { 'display.theme': 'dark', 'display.language': 'en' } })
    await waitFor(() => expect(screen.getByTestId('theme')).toHaveTextContent('dark'))
    expect(screen.getByTestId('language')).toHaveTextContent('fa')
  })
})
