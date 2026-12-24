// Note: these tests were not run -- the environment has no Node/npm/bun.
// They follow the vitest + testing-library style of the suite and are meant
// to be run once a Node environment is available (`npx vitest run src/components/tunnels`).
import { afterEach, describe, expect, it } from 'vitest'
import { useState } from 'react'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'

import { AdvancedSection } from './AdvancedSection'
import { defaultsFrom, type FormSet, type FormState } from './model'

/** Renders the section against a live form and prints the key values beside it. */
function Harness() {
  // Use real React state so the component re-renders on changes.
  // The component's setForm expects FormState | null, so we use that type,
  // but initialize with a non-null value that the test never changes to null.
  const [form, setForm] = useState<FormState | null>(() => ({ ...defaultsFrom({}), ikey: 12, okey: 12 }))
  const set: FormSet = (key, value) =>
    setForm((current) => (current ? { ...current, [key]: value } : current))
  // form is initialized non-null and never set to null in this test
  const currentForm = form!
  return (
    <div>
      <output data-testid="ikey">{currentForm.ikey === null ? 'none' : String(currentForm.ikey)}</output>
      <output data-testid="okey">{currentForm.okey === null ? 'none' : String(currentForm.okey)}</output>
      <AdvancedSection
        form={currentForm}
        set={set}
        setForm={setForm}
        fieldErrors={{}}
        open
        onOpenChange={() => undefined}
        usedKeys={new Set()}
        keyOwners={new Map()}
        persistenceOptions={[]}
        mtuAdvice={undefined}
        onKeyGenerationError={() => undefined}
      />
    </div>
  )
}

afterEach(() => {
  cleanup()
})

describe('the GRE key fields', () => {
  /**
   * A non-number became NaN, and JSON.stringify sends NaN as null -- which the
   * backend reads as "the key is gone". Saving a tunnel whose key field held a
   * stray letter silently erased the key, and the interface came up carrying
   * nothing.
   */
  it('ignores input that is not a whole number instead of writing NaN', () => {
    render(<Harness />)
    const ikey = screen.getByLabelText('Inbound key')
    const okey = screen.getByLabelText('Outbound key')

    // Digits still edit the number, mirrored across both directions.
    fireEvent.change(ikey, { target: { value: '56' } })
    expect(screen.getByTestId('ikey').textContent).toBe('56')
    expect(screen.getByTestId('okey').textContent).toBe('56')

    fireEvent.change(ikey, { target: { value: '56a' } })
    expect(screen.getByTestId('ikey').textContent).toBe('56')

    fireEvent.change(okey, { target: { value: 'x9' } })
    expect(screen.getByTestId('okey').textContent).toBe('56')

    // Clearing the field is still an edit: empty means "no key".
    fireEvent.change(ikey, { target: { value: '' } })
    expect(screen.getByTestId('ikey').textContent).toBe('none')
    expect(screen.getByTestId('okey').textContent).toBe('none')
  })
})
