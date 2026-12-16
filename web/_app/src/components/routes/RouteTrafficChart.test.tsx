import { describe, expect, it } from 'vitest'

import { sampleRates } from './RouteTrafficChart'
import type { RouteTrafficSample } from '@/lib/types'

/**
 * The stored buckets are aggregates over the configured
 * routes.aggregate_interval_seconds, not per-minute readings. The rate used to
 * divide by a hard-coded 60 -- written, degenerately, as
 * `sample.rx_bytes + sample.tx_bytes > 0 ? 60 : 60` -- so on a panel whose
 * aggregate is set to anything but the default minute the historical chart
 * overstated the speed: fivefold at a five-minute aggregate. The summary and
 * the value axis inherited the same error.
 */
describe('rates from the stored traffic buckets', () => {
  const sample = (rx: number, tx: number): RouteTrafficSample =>
    ({
      route_rule_id: 1,
      bucket_start_date: '2026-12-14T10:00:00Z',
      rx_bytes: rx,
      tx_bytes: tx,
      rx_packets: 0,
      tx_packets: 0,
      active_connections: 2,
      new_connections: 1,
    }) as RouteTrafficSample

  it('divides a bucket by the aggregate interval it covers', () => {
    expect(sampleRates([sample(6000, 3000)], 300)[0]).toMatchObject({
      rx: 20,
      tx: -10,
      rxRaw: 20,
      txRaw: 10,
      connections: 2,
    })
  })

  it('keeps the backend minute default while the setting has not reached the cache', () => {
    expect(sampleRates([sample(6000, 3000)], null)[0]).toMatchObject({ rx: 100, tx: -50 })
  })

  it('keeps the default when the setting carries nothing usable', () => {
    for (const unusable of [0, -5, Number.NaN]) {
      expect(sampleRates([sample(6000, 3000)], unusable)[0]).toMatchObject({ rx: 100, tx: -50 })
    }
  })

  it('draws the out direction below the axis and reports the raw value unsigned', () => {
    const [rate] = sampleRates([sample(6000, 3000)], 300)
    expect(rate.tx).toBe(-10)
    expect(rate.txRaw).toBe(10)
  })

  it('maps every bucket in order', () => {
    const rates = sampleRates(
      [
        { ...sample(6000, 3000), bucket_start_date: '2026-12-14T10:00:00Z' },
        { ...sample(12000, 6000), bucket_start_date: '2026-12-14T10:05:00Z' },
      ],
      300,
    )
    expect(rates.map((rate) => rate.at)).toEqual(['2026-12-14T10:00:00Z', '2026-12-14T10:05:00Z'])
    expect(rates.map((rate) => rate.rxRaw)).toEqual([20, 40])
  })
})
