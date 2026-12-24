import { describe, expect, it } from 'vitest'

import type { MonitorSnapshot } from '@/lib/types'
import { pruneSnapshots } from './useMonitorSummary'

function snapshot(tunnelId: number): MonitorSnapshot {
  return {
    tunnel_id: tunnelId,
    interface_name: `gre-a-${tunnelId}`,
    monitor_state_id: 20,
    state: 'Up',
    stats: {
      sent: 1,
      received: 1,
      lost: 0,
      pending: 0,
      loss_percent: 0,
      rtt_min_ms: 1,
      rtt_avg_ms: 1,
      rtt_max_ms: 1,
      rtt_mdev_ms: 0,
      jitter_ms: 0,
      last_rtt_ms: 1,
      last_reply_at: null,
    },
    enabled: true,
    since: '',
    updated_at: '',
  }
}

describe('pruneSnapshots', () => {
  it('drops live tunnels that are absent from the fresh summary', () => {
    const live = new Map([
      [1, snapshot(1)],
      [2, snapshot(2)],
    ])

    const pruned = pruneSnapshots(live, [snapshot(1)])

    expect([...pruned.keys()]).toEqual([1])
  })

  it('drops every live tunnel when the server reports none', () => {
    const pruned = pruneSnapshots(new Map([[1, snapshot(1)]]), [])

    expect(pruned.size).toBe(0)
  })

  it('returns the same map when nothing had to be removed', () => {
    const live = new Map([[1, snapshot(1)]])

    expect(pruneSnapshots(live, [snapshot(1)])).toBe(live)
  })
})
