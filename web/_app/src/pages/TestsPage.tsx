import { useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useQuery } from '@tanstack/react-query'
import { Activity, Loader2, Play, RefreshCw, Square, Trophy } from 'lucide-react'

import { api } from '@/lib/api'
import type {
  AnalyzeResult,
  MtuProbeResponse,
  PingSummary,
  TcpCheckResult,
  TunnelResponse,
  TunnelListResponse,
} from '@/lib/types'
import { formatCount, formatMs, formatPercent, tunnelLabel } from '@/lib/format'
import { usePreferences } from '@/providers/PreferencesProvider'
import { useDocumentTitle } from '@/hooks/useDocumentTitle'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Checkbox, Field, Select } from '@/components/ui/form'
import { Badge, EmptyState, ErrorState, Skeleton } from '@/components/ui/feedback'
import { Technical, TunnelName } from '@/components/ui/technical'
import { cn } from '@/lib/utils'

type TestState = 'waiting' | 'running' | 'complete' | 'skipped' | 'failed'

interface TestRow {
  entry: TunnelResponse
  state: TestState
  reason?: 'disabled' | 'down' | 'noPeer' | 'notSelected'
  summary?: PingSummary
  tcp?: TcpCheckResult
  mtu?: MtuProbeResponse['result']
  analysis?: AnalyzeResult
  diagnosticErrors?: { check: string; message: string }[]
  error?: string
}

type CompletedTestRow = TestRow & { summary: PingSummary }

async function optionalCheck<T>(
  check: string,
  run: () => Promise<T>,
  signal: AbortSignal,
): Promise<{ value?: T; error?: { check: string; message: string }; cancelled?: boolean }> {
  try {
    return { value: await run() }
  } catch (error) {
    if (signal.aborted) return { cancelled: true }
    return {
      error: {
        check,
        message: error instanceof Error ? error.message : String(error),
      },
    }
  }
}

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
  const [testMode, setTestMode] = useState<'quick' | 'full'>('quick')
  const [rows, setRows] = useState<TestRow[]>([])
  const [excludedIds, setExcludedIds] = useState<Set<number>>(() => new Set())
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
  const selected = useMemo(
    () => eligible.filter((entry) => !excludedIds.has(entry.tunnel.tunnel_id)),
    [eligible, excludedIds],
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
    if (!tunnelQuery.data || running || !selected.length) return
    const controller = new AbortController()
    abortRef.current = controller
    setRunning(true)
    setActiveTunnel('')
    const selectedIds = new Set(selected.map((entry) => entry.tunnel.tunnel_id))

    const initialRows = tunnelQuery.data.map((entry): TestRow => {
      const reason = skipReason(entry)
      if (reason) return { entry, state: 'skipped', reason }
      if (!selectedIds.has(entry.tunnel.tunnel_id)) {
        return { entry, state: 'skipped', reason: 'notSelected' }
      }
      return { entry, state: 'waiting' }
    })
    setRows(initialRows)

    try {
      for (const entry of selected) {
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
          let tcp: TcpCheckResult | undefined
          let mtu: MtuProbeResponse['result'] | undefined
          let analysis: AnalyzeResult | undefined
          const diagnosticErrors: { check: string; message: string }[] = []
          const saveCompletedRow = () =>
            setRows((current) =>
              current.map((row) =>
                row.entry.tunnel.tunnel_id === id
                  ? { entry, state: 'complete', summary, tcp, mtu, analysis, diagnosticErrors }
                  : row,
              ),
            )
          if (testMode === 'full') {
            const tcpCheck = await optionalCheck(
              'TCP',
              () =>
                api.post<TcpCheckResult>(
                  `/tunnels/${id}/diagnostics/tcp`,
                  { target: peerTarget(entry), timeout_seconds: 2 },
                  { signal: controller.signal },
                ),
              controller.signal,
            )
            tcp = tcpCheck.value
            if (tcpCheck.error) diagnosticErrors.push(tcpCheck.error)
            if (tcpCheck.cancelled || controller.signal.aborted) {
              saveCompletedRow()
              break
            }

            const mtuCheck = await optionalCheck(
              'MTU',
              () =>
                api.post<MtuProbeResponse>(
                  `/tunnels/${id}/diagnostics/mtu-probe`,
                  { probe_tunnel: false, timeout_seconds: 1 },
                  { signal: controller.signal },
                ),
              controller.signal,
            )
            mtu = mtuCheck.value?.result
            if (mtuCheck.error) diagnosticErrors.push(mtuCheck.error)
            if (mtuCheck.cancelled || controller.signal.aborted) {
              saveCompletedRow()
              break
            }

            const analysisCheck = await optionalCheck(
              'Analysis',
              () =>
                api.post<{ result: AnalyzeResult }>(
                  `/tunnels/${id}/diagnostics/analyze`,
                  { sample_seconds: 0.5 },
                  { signal: controller.signal },
                ),
              controller.signal,
            )
            analysis = analysisCheck.value?.result
            if (analysisCheck.error) diagnosticErrors.push(analysisCheck.error)
            if (analysisCheck.cancelled || controller.signal.aborted) {
              saveCompletedRow()
              break
            }
          }
          saveCompletedRow()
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
        <div>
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
          <p className="text-xs text-muted-foreground">
            {testMode === 'full' ? t('tests.fullModeNote') : t('tests.quickModeNote')}
          </p>
          <section aria-label={t('tests.selectTitle')} className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-xs font-semibold">{t('tests.selectTitle')}</h3>
                <p className="text-2xs text-muted-foreground">
                  {t('tests.selectedCount', { selected: selected.length, eligible: eligible.length })}
                </p>
              </div>
              <Button
                variant="ghost"
                size="sm"
                disabled={running || !eligible.length}
                onClick={() =>
                  setExcludedIds(
                    selected.length === eligible.length
                      ? new Set(eligible.map((entry) => entry.tunnel.tunnel_id))
                      : new Set(),
                  )
                }
              >
                {selected.length === eligible.length ? t('tests.clearSelection') : t('tests.selectAll')}
              </Button>
            </div>
            {eligible.length ? (
              <ul className="grid max-h-48 gap-1 overflow-y-auto rounded-lg border border-border/70 p-2 sm:grid-cols-2">
                {eligible.map(({ tunnel }) => {
                  const checked = !excludedIds.has(tunnel.tunnel_id)
                  const id = `test-tunnel-${tunnel.tunnel_id}`
                  return (
                    <li key={tunnel.tunnel_id}>
                      <div className="flex min-w-0 items-center gap-2 rounded-md px-2 py-1.5 hover:bg-muted/50">
                        <Checkbox
                          id={id}
                          checked={checked}
                          disabled={running}
                          aria-label={t('tests.selectTunnel', { name: tunnelLabel(tunnel) })}
                          onCheckedChange={(value) =>
                            setExcludedIds((current) => {
                              const next = new Set(current)
                              if (value) next.delete(tunnel.tunnel_id)
                              else next.add(tunnel.tunnel_id)
                              return next
                            })
                          }
                        />
                        <label htmlFor={id} className="min-w-0 cursor-pointer">
                          <TunnelName tunnel={tunnel} className="block truncate text-xs font-medium" />
                          <Technical className="block truncate text-2xs text-muted-foreground">
                            {tunnel.interface_name}
                          </Technical>
                        </label>
                      </div>
                    </li>
                  )
                })}
              </ul>
            ) : (
              <p className="rounded-lg border border-border/70 bg-surface-sunken p-3 text-xs text-muted-foreground">
                {tunnelQuery.data?.length ? t('tests.noEligibleTunnels') : t('tests.noTunnels')}
              </p>
            )}
          </section>
          <div className="flex flex-wrap items-end gap-3">
            <Field label={t('tests.modeLabel')} className="w-44">
              {({ id }) => (
                <Select
                  id={id}
                  value={testMode}
                  onValueChange={(value) => setTestMode(value as 'quick' | 'full')}
                  options={[
                    { value: 'quick', label: t('tests.modeQuick') },
                    { value: 'full', label: t('tests.modeFull') },
                  ]}
                  disabled={running}
                  aria-label={t('tests.modeLabel')}
                />
              )}
            </Field>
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
                disabled={tunnelQuery.isLoading || !selected.length}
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
            {!running && eligible.length ? (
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
                    {row.tcp || row.mtu || row.analysis ? (
                      <div className="grid gap-2 sm:col-span-full sm:grid-cols-3">
                        {row.tcp ? (
                          <div className="rounded-lg border border-border/60 p-2">
                            <p className="text-2xs text-muted-foreground">{t('tests.fullTcp')}</p>
                            <p className="mt-0.5 text-xs font-medium">
                              {row.tcp.accepted
                                ? t('tests.fullTcpAccepted')
                                : row.tcp.refused
                                  ? t('tests.fullTcpRefused')
                                  : t('tests.fullTcpFailed')}
                            </p>
                          </div>
                        ) : null}
                        {row.diagnosticErrors?.length ? (
                          <ul className="space-y-1 text-xs text-danger sm:col-span-full">
                            {row.diagnosticErrors.map(({ check, message }) => (
                              <li key={check}>{t('tests.fullCheckFailed', { check: t(`tests.checkName.${check}`), message })}</li>
                            ))}
                          </ul>
                        ) : null}
                        {row.mtu ? (
                          <div className="rounded-lg border border-border/60 p-2">
                            <p className="text-2xs text-muted-foreground">{t('tests.fullMtu')}</p>
                            <p className="mt-0.5 text-xs font-medium">
                              {formatCount(row.mtu.discovered_path_mtu, digits)} · {row.mtu.recommended_tunnel_mtu}
                            </p>
                          </div>
                        ) : null}
                        {row.analysis ? (
                          <div className="rounded-lg border border-border/60 p-2">
                            <p className="text-2xs text-muted-foreground">{t('tests.fullAnalysis')}</p>
                            <p className="mt-0.5 text-xs font-medium">
                              {row.analysis.verdict} · {row.analysis.confidence}
                            </p>
                          </div>
                        ) : null}
                      </div>
                    ) : null}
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
