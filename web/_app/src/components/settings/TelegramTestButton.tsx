import { useTranslation } from 'react-i18next'
import { useMutation } from '@tanstack/react-query'
import { Send } from 'lucide-react'

import { api } from '@/lib/api'
import { useToast } from '@/providers/ToastProvider'
import { Button } from '../ui/button'
import { describeError } from '../ui/feedback'

/**
 * A manual test for the Telegram settings, shown beside the enable switch.
 *
 * The settings are saved first; this sends one message with the current token,
 * chat and API base so an operator can confirm they are right before relying on
 * them. The result is reported as a toast: the endpoint is synchronous, so the
 * answer is the real outcome of one send.
 */
export function TelegramTestButton() {
  const { t } = useTranslation()
  const { toast } = useToast()

  const testMutation = useMutation({
    mutationFn: () => api.post<{ ok: boolean; detail: string }>('/notifications/telegram/test', {}),
    onSuccess: (data) =>
      toast({ tone: 'success', title: data.detail || t('settings.notifications.testSent') }),
    onError: (error) =>
      toast({ tone: 'error', title: t('errors.title'), description: describeError(error, t).message }),
  })

  return (
    <Button
      variant="secondary"
      size="sm"
      loading={testMutation.isPending}
      onClick={() => testMutation.mutate()}
    >
      <Send className="size-4" aria-hidden="true" />
      {t('settings.notifications.testAction')}
    </Button>
  )
}