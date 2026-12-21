import { afterEach, describe, expect, it } from 'vitest'
import { useState } from 'react'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, useLocation } from 'react-router-dom'

import { QuickActionsDialog } from './QuickActionsDialog'

afterEach(cleanup)

function LocationDisplay() {
  const location = useLocation()
  return <output aria-label="Current path">{location.pathname + location.search}</output>
}

function QuickActionsHarness() {
  const [open, setOpen] = useState(true)
  return (
    <>
      <QuickActionsDialog open={open} onOpenChange={setOpen} />
      <LocationDisplay />
    </>
  )
}

describe('quick actions', () => {
  it('filters destinations and opens the selected creation form', async () => {
    render(
      <MemoryRouter>
        <QuickActionsHarness />
      </MemoryRouter>,
    )

    fireEvent.change(screen.getByRole('textbox', { name: 'Search pages and actions' }), {
      target: { value: 'Create rule' },
    })

    expect(screen.getByRole('button', { name: 'Create rule' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Tunnels' })).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Create rule' }))

    await waitFor(() => expect(screen.getByLabelText('Current path')).toHaveTextContent('/routes?create=1'))
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
  })

  it('explains when a search has no matches', () => {
    render(
      <MemoryRouter>
        <QuickActionsHarness />
      </MemoryRouter>,
    )

    fireEvent.change(screen.getByRole('textbox', { name: 'Search pages and actions' }), {
      target: { value: 'not a page' },
    })

    expect(screen.getByRole('status')).toHaveTextContent('No matching pages or actions')
  })
})
