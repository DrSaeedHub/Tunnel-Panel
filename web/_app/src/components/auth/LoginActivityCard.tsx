import { Link } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { useQuery } from '@tanstack/react-query'
import { History } from 'lucide-react'

import { api } from '@/lib/api'
import { formatCount, formatDateTime } from '@/lib/format'
import type { AuditResponse } from '@/lib/types'
import { usePreferences } from '@/providers/PreferencesProvider'
import { Badge, ErrorState, Skeleton } from '@/components/ui/feedback'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { DisclosurePanel } from '@/components/ui/disclosure'

export function LoginActivityCard({ compact = false }: { compact?: boolean }) {
  const { t } = useTranslation()
  const { calendar, digits, language } = usePreferences()

  const successQuery = useQuery({
    queryKey: ['audit', 'login-success'],
    queryFn: () =>
      api.get<AuditResponse>('/audit', {
        query: { action: 'Login', target_type: 'AppUser', limit: 10 },
      }),
    staleTime: 30_000,
    refetchInterval: 60_000,
  })
  const failedQuery = useQuery({
    queryKey: ['audit', 'login-failed'],
    queryFn: () =>
      api.get<AuditResponse>('/audit', {
        query: { action: 'LoginFailed', target_type: 'AppUser', limit: 10 },
      }),
    staleTime: 30_000,
    refetchInterval: 60_000,
  })

  const successCount = successQuery.data?.total ?? 0
  const failedCount = failedQuery.data?.total ?? 0
  const number = (value: number) => formatCount(value, digits, language)
  const entries = [
    ...(successQuery.data?.entries ?? []),
    ...(failedQuery.data?.entries ?? []),
  ].sort((left, right) => right.created_date.localeCompare(left.created_date)).slice(0, 10)
  const counts = (
    <span className="flex flex-wrap gap-1.5">
      <Badge tone="ok">
        {t('settings.account.loginSuccessCount', {
          count: successCount,
          formattedCount: successQuery.data ? number(successCount) : '—',
        })}
      </Badge>
      <Badge tone={failedCount ? 'danger' : 'neutral'}>
        {t('settings.account.loginFailedCount', {
          count: failedCount,
          formattedCount: failedQuery.data ? number(failedCount) : '—',
        })}
      </Badge>
    </span>
  )

  const history = successQuery.isLoading || failedQuery.isLoading ? (
    <Skeleton className="h-16" />
  ) : successQuery.error || failedQuery.error ? (
    <ErrorState
      error={successQuery.error ?? failedQuery.error}
      onRetry={() => {
        void successQuery.refetch()
        void failedQuery.refetch()
      }}
      compact
    />
  ) : entries.length === 0 ? (
    <p className="text-xs text-muted-foreground">{t('settings.account.noLoginActivity')}</p>
  ) : (
    <ul className="divide-y divide-border">
      {entries.map((entry) => (
        <li
          key={entry.audit_log_id}
          className="flex flex-wrap items-baseline justify-between gap-2 py-2.5 text-xs"
        >
          <span className="flex items-center gap-2">
            <Badge tone={entry.is_success ? 'ok' : 'danger'}>
              {entry.is_success ? t('audit.success') : t('audit.failure')}
            </Badge>
            <span>
              {entry.is_success ? t('audit.actions.Login') : t('audit.actions.LoginFailed')}
            </span>
            {entry.username ? <span className="text-muted-foreground">{entry.username}</span> : null}
          </span>
          <span dir="ltr" className="text-2xs text-muted-foreground">
            {entry.client_ip} · {formatDateTime(entry.created_date, { locale: language, calendar, digits })}
          </span>
        </li>
      ))}
    </ul>
  )

  if (compact) {
    return (
      <DisclosurePanel
        title={
          <span className="inline-flex items-center gap-2">
            <History className="size-4" aria-hidden="true" />
            {t('settings.account.loginActivity')}
          </span>
        }
        description={t('settings.account.loginActivityHint')}
        aside={counts}
        contentClassName="space-y-3"
      >
        {history}
        <Button asChild variant="secondary" size="sm">
          <Link to="/settings?section=account">{t('settings.account.loginActivityDetails')}</Link>
        </Button>
      </DisclosurePanel>
    )
  }

  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <CardTitle>{t('settings.account.loginActivity')}</CardTitle>
            <p className="mt-0.5 text-xs text-muted-foreground">
              {t('settings.account.loginActivityHint')}
            </p>
          </div>
          {counts}
        </div>
      </CardHeader>
      <CardContent>{history}</CardContent>
    </Card>
  )
}
