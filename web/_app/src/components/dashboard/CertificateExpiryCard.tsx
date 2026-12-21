import { Link } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { useQuery } from '@tanstack/react-query'
import { AlertTriangle, ArrowRight } from 'lucide-react'

import { api } from '@/lib/api'
import { formatDateTime } from '@/lib/format'
import type { PanelAddress } from '@/lib/types'
import { usePreferences } from '@/providers/PreferencesProvider'
import { Button } from '../ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '../ui/card'

const EXPIRY_WARNING_DAYS = 30

export function CertificateExpiryCard() {
  const { t } = useTranslation()
  const { language, calendar, digits } = usePreferences()
  const addressQuery = useQuery({
    queryKey: ['system', 'address'],
    queryFn: () => api.get<PanelAddress>('/system/address'),
    staleTime: 60_000,
  })

  const address = addressQuery.data
  const expiry = address?.tls_certificate_expiry
  const needsAttention =
    address?.tls_certificate_expiry_error ||
    (expiry && (expiry.expired || expiry.days_remaining <= EXPIRY_WARNING_DAYS))

  if (!needsAttention) return null

  const formattedDate = expiry
    ? formatDateTime(expiry.expires_at, { locale: language, calendar, digits })
    : ''

  return (
    <Card role="alert" className="border-warning/40">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-warning">
          <AlertTriangle className="size-4" aria-hidden="true" />
          {t('dashboard.certificateExpiry.title')}
        </CardTitle>
      </CardHeader>
      <CardContent className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-sm text-muted-foreground">
          {address?.tls_certificate_expiry_error || !expiry
            ? t('dashboard.certificateExpiry.inspectionFailed')
            : expiry.expired
              ? t('dashboard.certificateExpiry.expired', { date: formattedDate })
              : t('dashboard.certificateExpiry.expiresSoon', {
                  days: expiry.days_remaining,
                  date: formattedDate,
                })}
        </p>
        <Button asChild size="sm" variant="secondary">
          <Link to="/settings#settings-address">
            {t('dashboard.certificateExpiry.openSettings')}
            <ArrowRight className="size-3.5" aria-hidden="true" />
          </Link>
        </Button>
      </CardContent>
    </Card>
  )
}
