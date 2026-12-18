// Note: these tests were not run -- the environment has no Node/npm/bun.
// They follow the vitest + testing-library style of the suite and are meant
// to be run once a Node environment is available (`npx vitest run src/components/tunnels`).
import { afterEach, describe, expect, it } from 'vitest'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'

import { AdvancedSection } from './AdvancedSection'
import { defaultsFrom, type FormSet, type FormState } from './model'

/** Renders the section against a live form and prints the key values beside it. */
function Harness() {
  // Use a ref-like pattern to avoid TypeScript narrowing the state type
  const formRef = { current: { ...defaultsFrom({}), ikey: 12, okey: 12 } as FormState }
  const setForm = (value: FormState | null | ((prev: FormState | null) => FormState | null)) => {
    formRef.current = typeof value === 'function' ? value(formRef.current)! : value!
  }
  const set: FormSet = (key, value) =>
    setForm((current) => (current ? { ...current, [key]: value } : current))
  return (
    <div>
      <output data-testid="ikey">{formRef.current.ikey === null ? 'none' : String(formRef.current.ikey)}</output>
      <output data-testid="okey">{formRef.current.okey === null ? 'none' : String(formRef.current.okey)}</output>
      <AdvancedSection
        form={formRef.current}
        set={set}
        setForm={setForm}
        fieldErrors={{}}
        open
        onOpenChange={() => undefined}
        usedKeys={new Set()}
        keyOwners={new Map()}
        persistenceOptions={[]}
        mtuAdvice={undefined}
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
