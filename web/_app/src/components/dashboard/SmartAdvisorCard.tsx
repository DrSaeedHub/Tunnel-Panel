import { Link } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { useQuery } from '@tanstack/react-query'
import { Activity, AlertTriangle, CheckCircle2, Network, Waypoints } from 'lucide-react'

import { api } from '@/lib/api'
import { ReconcileStatus, type ReconcileReport } from '@/lib/types'
import type { MonitorSummary } from '@/hooks/useMonitorSummary'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/feedback'

export function SmartAdvisorCard({ monitor }: { monitor: MonitorSummary }) {
  const { t } = useTranslation()
  const reconcileQuery = useQuery({
    queryKey: ['reconcile'],
    queryFn: () => api.get<ReconcileReport>('/reconcile'),
    staleTime: 30_000,
  })

  if (reconcileQuery.isLoading || monitor.isLoading) return null
  if (reconcileQuery.error) return null

  const report = reconcileQuery.data
  const counts = monitor.counts ?? { up: 0, degraded: 0, down: 0, unknown: 0, disabled: 0, total: 0 }
  const tunnelIssues = (report?.items ?? []).filter(
    (item) =>
      item.reconcile_status_id !== ReconcileStatus.InSync &&
      item.reconcile_status_id !== ReconcileStatus.Unmanaged &&
      !item.is_ignored,
  )
  const routeIssues = (report?.routes ?? []).filter(
    (item) => item.reconcile_status_id !== ReconcileStatus.InSync && !item.actions.includes('ignore'),
  )
  const forwardingOff =
    report?.route_findings.ip_forwarding_expected === true &&
    report.route_findings.ip_forwarding_enabled !== true

  const recommendations: Array<{
    key: string
    Icon: typeof Activity
    tone: 'danger' | 'warn' | 'ok'
    title: string
    body: string
    to: string
  }> = []

  if (counts.down > 0) {
    recommendations.push({
      key: 'down',
      Icon: AlertTriangle,
      tone: 'danger',
      title: t('smartAdvisor.downTitle', { count: counts.down }),
      body: t('smartAdvisor.downBody'),
      to: '/tunnels?status=Down',
    })
  } else if (counts.degraded > 0) {
    recommendations.push({
      key: 'degraded',
      Icon: Activity,
      tone: 'warn',
      title: t('smartAdvisor.degradedTitle', { count: counts.degraded }),
      body: t('smartAdvisor.degradedBody'),
      to: '/tunnels?status=Degraded',
    })
  }

  if (tunnelIssues.length > 0) {
    recommendations.push({
      key: 'tunnel-drift',
      Icon: Network,
      tone: 'warn',
      title: t('smartAdvisor.driftTitle', { count: tunnelIssues.length }),
      body: t('smartAdvisor.driftBody'),
      to: '/tunnels',
    })
  }

  if (forwardingOff) {
    recommendations.push({
      key: 'forwarding',
      Icon: Waypoints,
      tone: 'danger',
      title: t('smartAdvisor.forwardingTitle'),
      body: t('smartAdvisor.forwardingBody'),
      to: '/routes',
    })
  } else if (routeIssues.length > 0) {
    recommendations.push({
      key: 'route-drift',
      Icon: Waypoints,
      tone: 'warn',
      title: t('smartAdvisor.routeDriftTitle', { count: routeIssues.length }),
      body: t('smartAdvisor.routeDriftBody'),
      to: '/routes',
    })
  }

  const healthy =
    recommendations.length === 0 &&
    counts.up > 0 &&
    report?.route_findings.readable !== false

  return (
    <Card className={healthy ? 'border-ok/30' : 'border-warn/30'}>
      <CardHeader>
        <div className="flex flex-wrap items-center gap-2">
          <CardTitle className="flex items-center gap-2">
            <Activity className="size-4" aria-hidden="true" />
            {t('smartAdvisor.title')}
          </CardTitle>
          <Badge tone={healthy ? 'ok' : 'accent'}>
            {healthy ? t('smartAdvisor.liveStable') : t('smartAdvisor.liveAnalysis')}
          </Badge>
        </div>
      </CardHeader>
      <CardContent>
        {healthy ? (
          <div className="flex items-start gap-3">
            <CheckCircle2 className="mt-0.5 size-5 shrink-0 text-ok" aria-hidden="true" />
            <div>
              <p className="text-sm font-medium">{t('smartAdvisor.healthyTitle')}</p>
              <p className="mt-1 text-xs text-muted-foreground">
                {t('smartAdvisor.healthyBody', { count: counts.up })}
              </p>
            </div>
          </div>
        ) : recommendations.length === 0 ? (
          <p className="text-xs text-muted-foreground">{t('smartAdvisor.waitingBody')}</p>
        ) : (
          <ul className="divide-y divide-border">
            {recommendations.map(({ key, Icon, tone, title, body, to }) => (
              <li key={key} className="flex flex-wrap items-center justify-between gap-3 py-3 first:pt-0 last:pb-0">
                <div className="flex min-w-0 items-start gap-3">
                  <Icon
                    className={tone === 'danger' ? 'mt-0.5 size-4 shrink-0 text-danger' : 'mt-0.5 size-4 shrink-0 text-warn'}
                    aria-hidden="true"
                  />
                  <div className="min-w-0">
                    <p className="text-sm font-medium">{title}</p>
                    <p className="mt-0.5 text-xs text-muted-foreground">{body}</p>
                  </div>
                </div>
                <Button asChild variant="secondary" size="sm">
                  <Link to={to}>{t('smartAdvisor.open')}</Link>
                </Button>
              </li>
            ))}
          </ul>
        )}
      </CardContent>
    </Card>
  )
}
