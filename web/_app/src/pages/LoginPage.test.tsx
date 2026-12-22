import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'

const mocks = vi.hoisted(() => ({
  clearExpiry: vi.fn(),
  login: vi.fn().mockResolvedValue({}),
  navigate: vi.fn(),
  setLanguage: vi.fn(),
}))

vi.mock('@/providers/AuthProvider', () => ({
  useAuth: () => ({
    status: 'anonymous',
    login: mocks.login,
    sessionExpired: false,
    clearExpiry: mocks.clearExpiry,
  }),
}))

vi.mock('@/providers/PreferencesProvider', () => ({
  usePreferences: () => ({ language: 'en', setLanguage: mocks.setLanguage }),
}))

vi.mock('react-router-dom', async () => {
  const actual = await vi.importActual<typeof import('react-router-dom')>('react-router-dom')
  return { ...actual, useNavigate: () => mocks.navigate }
})

import LoginPage from './LoginPage'

afterEach(() => {
  cleanup()
  vi.clearAllMocks()
})

describe('the login language selector', () => {
  it('shows translated language names directly above the sign-in form without flags', () => {
    const { container } = render(
      <MemoryRouter>
        <LoginPage />
      </MemoryRouter>,
    )

    const nav = screen.getByRole('navigation', { name: 'Change language' })
    const form = container.querySelector('form')
    expect(form).not.toBeNull()
    expect(nav.compareDocumentPosition(form!) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    expect(screen.getByRole('button', { name: 'فارسی' })).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Русский' })).toBeTruthy()
    for (const flag of ['🇮🇷', '🇬🇧', '🇷🇺']) {
      expect(container.textContent).not.toContain(flag)
    }
  })

  it('applies the chosen language before sign-in', () => {
    render(
      <MemoryRouter>
        <LoginPage />
      </MemoryRouter>,
    )

    fireEvent.click(screen.getByRole('button', { name: 'فارسی' }))
    expect(mocks.setLanguage).toHaveBeenCalledWith('fa')
  })
})
