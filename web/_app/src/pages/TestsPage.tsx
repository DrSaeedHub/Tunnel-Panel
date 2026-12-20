import { useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useQuery } from '@tanstack/react-query'
import { Activity, Loader2, Play, RefreshCw, Square, Trophy } from 'lucide-react'

import { api } from '@/lib/api'
import type { PingSummary, TunnelResponse, TunnelListResponse } from '@/lib/types'
import { formatMs, formatPercent, tunnelLabel } from '@/lib/format'
import { usePreferences } from '@/providers/PreferencesProvider'
import { useDocumentTitle } from '@/hooks/useDocumentTitle'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Field, Select } from '@/components/ui/form'
import { Badge, EmptyState, ErrorState, Skeleton } from '@/components/ui/feedback'
import { Technical, TunnelName } from '@/components/ui/technical'
import { cn } from '@/lib/utils'

type TestState = 'waiting' | 'running' | 'complete' | 'skipped' | 'failed'

interface TestRow {
  entry: TunnelResponse
  state: TestState
  reason?: 'disabled' | 'down' | 'noPeer'
  summary?: PingSummary
  error?: string
}

type CompletedTestRow = TestRow & { summary: PingSummary }

const SAMPLE_OPTIONS = [
  { value: '5', label: '5' },
  { value: '10', label: '10' },
  { value: '20', label: '20' },
]

async function loadTunnels(): Promise<TunnelResponse[]> {
  const pageSize = 1000
  const tunnels: TunnelResponse[] = []
  let total: number
  do {
    const page = await api.get<TunnelListResponse>('/tunnels', {
      query: { limit: pageSize, offset: tunnels.length },
    })
    const pageTunnels = page.tunnels ?? []
    tunnels.push(...pageTunnels)
    total = page.total
    if (pageTunnels.length === 0) break
  } while (tunnels.length < total)
  return tunnels
}

function peerTarget(entry: TunnelResponse): string {
  const tunnel = entry.tunnel
  return (
    tunnel.monitor_target?.trim() ||
    tunnel.addresses.find((address) => address.is_primary)?.peer_address?.trim() ||
    tunnel.addresses[0]?.peer_address?.trim() ||
    ''
  )
}

function skipReason(entry: TunnelResponse): TestRow['reason'] {
  if (!entry.tunnel.is_enabled) return 'disabled'
  if (!entry.observed?.exists || !entry.observed.is_up) return 'down'
  if (!peerTarget(entry)) return 'noPeer'
  return undefined
}

function recommendation(rows: TestRow[]): CompletedTestRow | undefined {
  return rows
    .filter(
      (row): row is CompletedTestRow =>
        row.state === 'complete' && row.summary !== undefined && row.summary.received > 0,
    )
    .sort((left, right) => {
      const a = left.summary
      const b = right.summary
      return (
        a.loss_percent - b.loss_percent ||
        (a.jitter_ms ?? Number.POSITIVE_INFINITY) - (b.jitter_ms ?? Number.POSITIVE_INFINITY) ||
        (a.rtt_avg_ms ?? Number.POSITIVE_INFINITY) - (b.rtt_avg_ms ?? Number.POSITIVE_INFINITY)
      )
    })[0]
}

export default function TestsPage() {
  const { t } = useTranslation()
  const { digits } = usePreferences()
  const [sampleCount, setSampleCount] = useState('10')
  const [rows, setRows] = useState<TestRow[]>([])
  const [running, setRunning] = useState(false)
  const [activeTunnel, setActiveTunnel] = useState('')
  const abortRef = useRef<AbortController | null>(null)

  useDocumentTitle(t('tests.title'))

  const tunnelQuery = useQuery({
    queryKey: ['tunnels', 'comparison-test'],
    queryFn: loadTunnels,
    staleTime: 10_000,
  })

  const eligible = useMemo(
    () => (tunnelQuery.data ?? []).filter((entry) => !skipReason(entry)),
    [tunnelQuery.data],
  )
  const displayRows = useMemo(
    () =>
      rows.length
        ? rows
        : (tunnelQuery.data ?? []).map((entry): TestRow => {
            const reason = skipReason(entry)
            return { entry, state: reason ? 'skipped' : 'waiting', reason }
          }),
    [rows, tunnelQuery.data],
  )
  const best = useMemo(() => recommendation(displayRows), [displayRows])

  async function runTests() {
    if (!tunnelQuery.data || running) return
    const controller = new AbortController()
    abortRef.current = controller
    setRunning(true)
    setActiveTunnel('')

    const initialRows = tunnelQuery.data.map((entry): TestRow => {
      const reason = skipReason(entry)
      return { entry, state: reason ? 'skipped' : 'waiting', reason }
    })
    setRows(initialRows)

    try {
      for (const entry of eligible) {
        if (controller.signal.aborted) break
        const id = entry.tunnel.tunnel_id
        setActiveTunnel(tunnelLabel(entry.tunnel))
        setRows((current) =>
          current.map((row) => (row.entry.tunnel.tunnel_id === id ? { entry, state: 'running' } : row)),
        )
        try {
          const summary = await api.post<PingSummary>(
            `/tunnels/${id}/diagnostics/ping-once`,
            {
              count: Number(sampleCount),
              interval_seconds: 0.2,
              timeout_seconds: 1,
              target: peerTarget(entry),
            },
            { signal: controller.signal },
          )
          setRows((current) =>
            current.map((row) =>
              row.entry.tunnel.tunnel_id === id ? { entry, state: 'complete', summary } : row,
            ),
          )
        } catch (error) {
          if (controller.signal.aborted) break
          setRows((current) =>
            current.map((row) =>
              row.entry.tunnel.tunnel_id === id
                ? { entry, state: 'failed', error: error instanceof Error ? error.message : String(error) }
                : row,
            ),
          )
        }
      }
    } finally {
      if (controller.signal.aborted) {
        setRows((current) =>
          current.map((row) =>
            row.state === 'running' || row.state === 'waiting' ? { ...row, state: 'skipped' } : row,
          ),
        )
      }
      setRunning(false)
      setActiveTunnel('')
      abortRef.current = null
    }
  }

  function stopTests() {
    abortRef.current?.abort()
  }

  const stateTone: Record<TestState, 'neutral' | 'accent' | 'ok' | 'warn' | 'danger'> = {
    waiting: 'neutral',
    running: 'accent',
    complete: 'ok',
    skipped: 'neutral',
    failed: 'danger',
  }

  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div className="space-y-1">
          <h1 className="display text-2xl font-semibold">{t('tests.title')}</h1>
          <p className="max-w-3xl text-sm text-muted-foreground">{t('tests.subtitle')}</p>
        </div>
        <Button
          variant="ghost"
          size="sm"
          onClick={() => {
            setRows([])
            void tunnelQuery.refetch()
          }}
          disabled={running}
        >
          <RefreshCw className="size-4" aria-hidden="true" />
          {t('actions.refresh')}
        </Button>
      </header>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Activity className="size-4 text-muted-foreground" aria-hidden="true" />
            {t('tests.setupTitle')}
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <p className="text-sm text-muted-foreground">{t('tests.temporaryNote')}</p>
          <div className="flex flex-wrap items-end gap-3">
            <Field label={t('tests.sampleCount')} className="w-40">
              {({ id }) => (
                <Select
                  id={id}
                  value={sampleCount}
                  onValueChange={setSampleCount}
                  options={SAMPLE_OPTIONS.map(({ value }) => ({
                    value,
                    label: t('tests.sampleOption', { count: value }),
                  }))}
                  disabled={running}
                  aria-label={t('tests.sampleCount')}
                />
              )}
            </Field>
            {running ? (
              <Button variant="danger" onClick={stopTests}>
                <Square className="size-4" aria-hidden="true" />
                {t('tests.stop')}
              </Button>
            ) : (
              <Button
                variant="primary"
                onClick={() => void runTests()}
                disabled={tunnelQuery.isLoading || !eligible.length}
              >
                <Play className="size-4" aria-hidden="true" />
                {t('tests.run')}
              </Button>
            )}
            {running ? (
              <span className="inline-flex items-center gap-2 text-xs text-muted-foreground" role="status">
                <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />
                {t('tests.testingTunnel', { name: activeTunnel })}
              </span>
            ) : null}
            {!running && tunnelQuery.data?.length ? (
              <span className="text-xs text-muted-foreground">
                {t('tests.readyCount', { count: eligible.length })}
              </span>
            ) : null}
          </div>
          <p className="rounded-lg border border-warn/30 bg-warn-muted/30 p-3 text-xs text-muted-foreground">
            {t('tests.throughputNote')}
          </p>
        </CardContent>
      </Card>

      {tunnelQuery.isLoading ? (
        <Card>
          <CardContent className="space-y-3">
            <Skeleton className="h-6 w-1/3" />
            <Skeleton className="h-12" />
            <Skeleton className="h-12" />
          </CardContent>
        </Card>
      ) : tunnelQuery.error ? (
        <ErrorState error={tunnelQuery.error} onRetry={() => void tunnelQuery.refetch()} />
      ) : !tunnelQuery.data?.length ? (
        <Card>
          <CardContent>
            <EmptyState icon={<Activity className="size-5" />} title={t('tests.noTunnels')} />
          </CardContent>
        </Card>
      ) : (
        <>
          {best ? (
            <Card ink>
              <CardContent className="flex items-start gap-3">
                <Trophy className="mt-0.5 size-5 text-accent" aria-hidden="true" />
                <div>
                  <p className="text-xs text-muted-foreground">{t('tests.recommended')}</p>
                  <p className="mt-1 text-lg font-semibold">
                    <TunnelName tunnel={best.entry.tunnel} />
                  </p>
                  <p className="mt-1 text-xs text-muted-foreground">
                    {t('tests.recommendationReason', {
                      loss: formatPercent(best.summary.loss_percent, digits),
                      jitter: formatMs(best.summary.jitter_ms, digits) ?? '—',
                      latency: formatMs(best.summary.rtt_avg_ms, digits) ?? '—',
                    })}
                  </p>
                </div>
              </CardContent>
            </Card>
          ) : rows.some((row) => row.state === 'complete' || row.state === 'failed') ? (
            <Card>
              <CardContent>
                <p className="text-sm text-muted-foreground">{t('tests.noRecommendation')}</p>
              </CardContent>
            </Card>
          ) : null}

          <Card>
            <CardHeader>
              <CardTitle>{t('tests.resultsTitle')}</CardTitle>
              <Badge>{t('tests.tunnelCount', { count: tunnelQuery.data.length })}</Badge>
            </CardHeader>
            <CardContent className="space-y-2">
              {displayRows.map((row) => {
                const { entry } = row
                const state = row.state
                const summary = row?.summary
                const reason = row?.reason
                return (
                  <div
                    key={entry.tunnel.tunnel_id}
                    className={cn(
                      'grid gap-3 rounded-xl border border-border/70 bg-surface/60 p-3 sm:grid-cols-[minmax(10rem,1.4fr)_minmax(7rem,0.8fr)_repeat(3,minmax(5rem,0.7fr))]',
                      best?.entry.tunnel.tunnel_id === entry.tunnel.tunnel_id && 'border-accent/50 bg-accent-muted/20',
                    )}
                  >
                    <div className="min-w-0">
                      <p className="truncate text-sm font-medium">
                        <TunnelName tunnel={entry.tunnel} />
                      </p>
                      <Technical className="mt-0.5 block truncate text-2xs text-muted-foreground">
                        {entry.tunnel.interface_name}
                      </Technical>
                    </div>
                    <div className="flex items-center">
                      <Badge tone={stateTone[state]}>{t(`tests.state.${state}`)}</Badge>
                      {reason ? (
                        <span className="ms-2 text-2xs text-muted-foreground">{t(`tests.skip.${reason}`)}</span>
                      ) : null}
                    </div>
                    <Metric label={t('tests.loss')} value={summary ? formatPercent(summary.loss_percent, digits) : '—'} />
                    <Metric label={t('tests.latency')} value={formatMs(summary?.rtt_avg_ms, digits) ?? '—'} />
                    <Metric label={t('tests.jitter')} value={formatMs(summary?.jitter_ms, digits) ?? '—'} />
                    {row?.error ? (
                      <p className="text-xs text-danger sm:col-span-full">{t('tests.failedReason', { message: row.error })}</p>
                    ) : null}
                  </div>
                )
              })}
            </CardContent>
          </Card>
        </>
      )}
    </div>
  )
}

function Metric({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <p className="text-2xs text-muted-foreground">{label}</p>
      <p className="readout mt-0.5 text-sm">{value}</p>
    </div>
  )
}
