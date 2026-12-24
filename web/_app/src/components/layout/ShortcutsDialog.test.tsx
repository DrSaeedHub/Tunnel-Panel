import { afterEach, describe, expect, it } from 'vitest'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { useState } from 'react'
import { MemoryRouter } from 'react-router-dom'

import { useShortcuts } from './ShortcutsDialog'

afterEach(cleanup)

function ShortcutHarness() {
  const [opened, setOpened] = useState(false)
  useShortcuts({ onShowShortcuts: () => {}, onShowQuickActions: () => setOpened(true) })
  return <output>{opened ? 'quick actions opened' : 'closed'}</output>
}

describe('quick action keyboard shortcut', () => {
  it.each([{ key: 'k', ctrlKey: true }, { key: 'K', metaKey: true }])(
    'opens quick actions with the supported modifier: %o',
    (init) => {
      render(
        <MemoryRouter>
          <ShortcutHarness />
        </MemoryRouter>,
      )

      fireEvent.keyDown(window, init)
      expect(screen.getByText('quick actions opened')).toBeInTheDocument()
    },
  )
})
