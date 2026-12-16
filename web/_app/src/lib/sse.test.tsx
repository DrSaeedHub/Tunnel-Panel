// Note: these tests were not run -- the environment has no Node/npm/bun.
// They follow the vitest + testing-library style of the suite and are meant
// to be run once a Node environment is available (`npx vitest run src/lib`).
import { act, afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, render, screen } from '@testing-library/react'

import { useEventStream } from './sse'

class FakeEventSource {
  static instances: FakeEventSource[] = []
  onopen: (() => void) | null = null
  onerror: (() => void) | null = null
  closed = false
  listeners = new Map<string, (event: MessageEvent<string>) => void>()

  constructor(public url: string) {
    FakeEventSource.instances.push(this)
  }

  addEventListener(name: string, handler: (event: MessageEvent<string>) => void) {
    this.listeners.set(name, handler)
  }

  close() {
    this.closed = true
  }

  emit(name: string, data: unknown) {
    this.listeners.get(name)?.({ data: JSON.stringify(data) } as MessageEvent<string>)
  }
}

vi.stubGlobal('EventSource', FakeEventSource)

function Probe({ events }: { events: Record<string, (data: unknown) => void> }) {
  const state = useEventStream('/monitor/stream', { events })
  return (
    <output data-testid="stream">
      {state.status}|{state.lastEventAt === null ? 'never' : 'seen'}|
      {state.stale ? 'stale' : 'fresh'}
    </output>
  )
}

afterEach(() => {
  cleanup()
  FakeEventSource.instances = []
  vi.unstubAllGlobals()
})

describe('useEventStream', () => {
  it('marks the stream live on connect and on every event, and hands the handler the decoded frame', () => {
    const seen: unknown[] = []
    render(<Probe events={{ tick: (data) => seen.push(data) }} />)
    expect(screen.getByTestId('stream').textContent).toBe('connecting|never|fresh')

    const source = FakeEventSource.instances[0]
    act(() => source.onopen?.())
    expect(screen.getByTestId('stream').textContent).toBe('live|never|fresh')

    // Every event refreshes the state to {status, lastEventAt, stale} -- and
    // nothing else: the update carries no dead payload left over from an old
    // shape, and the handler still receives the frame.
    act(() => source.emit('tick', { n: 1 }))
    expect(seen).toEqual([{ n: 1 }])
    expect(screen.getByTestId('stream').textContent).toBe('live|seen|fresh')

    act(() => source.emit('tick', { n: 2 }))
    expect(seen).toEqual([{ n: 1 }, { n: 2 }])
    expect(screen.getByTestId('stream').textContent).toBe('live|seen|fresh')
  })
})
