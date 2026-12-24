// Note: these tests were not run -- the environment has no Node/npm/bun.
// They follow the vitest + testing-library style of the suite and are meant
// to be run once a Node environment is available (`npx vitest run src/components/dashboard`).
import { describe, expect, it } from 'vitest'

import type { MetricsSnapshot, NetInterface } from '@/lib/types'
import { historySeries } from './TrafficCard'

/** One history point carrying a single interface; the card only reads the rates. */
function point(name: string, rx: number, tx: number): MetricsSnapshot {
  const iface = {
    name,
    rx_bytes_per_second: rx,
    tx_bytes_per_second: tx,
  } as NetInterface
  return {
    network: { interfaces: [iface], totals: {} },
  } as unknown as MetricsSnapshot
}

/**
 * The breakdown's per-interface series.
 *
 * It used to be rebuilt for every row on every snapshot -- each call walked
 * the whole history and searched each point's interfaces for one name. One
 * pass builds every series once.
 */
describe('historySeries', () => {
  it('builds one summed series per interface, in point order', () => {
    const history = [
      point('eth0', 10, 5),
      point('eth0', 20, 5),
      point('wlan0', 7, 1),
    ]

    const series = historySeries(history)

    expect(series.get('eth0')).toEqual([15, 25, 0])
    expect(series.get('wlan0')).toEqual([0, 0, 8])
    expect(series.size).toBe(2)
  })

  it('reads zero where a point has no such interface, like the rows did', () => {
    const history = [
      point('gre-a-0', 1, 2),
      point('gre-a-0', 0, 0),
    ]

    const series = historySeries(history)

    expect(series.get('gre-a-0')).toEqual([3, 0])
    // An interface absent from every point has no row: the card renders no
    // sparkline rather than a fake flat line of zeros.
    expect(series.get('eth0')).toBeUndefined()
  })

  it('handles several interfaces inside one point', () => {
    const ifaceA = { name: 'a', rx_bytes_per_second: 1, tx_bytes_per_second: 2 } as NetInterface
    const ifaceB = { name: 'b', rx_bytes_per_second: 30, tx_bytes_per_second: 40 } as NetInterface
    const history = [
      { network: { interfaces: [ifaceA, ifaceB], totals: {} } } as unknown as MetricsSnapshot,
    ]

    const series = historySeries(history)

    expect(series.get('a')).toEqual([3])
    expect(series.get('b')).toEqual([70])
  })
})
