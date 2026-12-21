import { useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { ArrowRight, FlaskConical, Gauge, Network, Plus, Search, Settings, Waypoints } from 'lucide-react'

import { cn } from '@/lib/utils'
import { Input } from '../ui/form'
import { Dialog, DialogBody, DialogContent, DialogHeader, DialogTitle } from '../ui/overlay'

const QUICK_ACTIONS = [
  { id: 'dashboard', label: 'nav.dashboard', to: '/', Icon: Gauge },
  { id: 'tunnels', label: 'nav.tunnels', to: '/tunnels', Icon: Network },
  { id: 'createTunnel', label: 'actions.createTunnel', to: '/tunnels?create=1', Icon: Plus },
  { id: 'routes', label: 'nav.routes', to: '/routes', Icon: Waypoints },
  { id: 'createRoute', label: 'actions.createRoute', to: '/routes?create=1', Icon: Plus },
  { id: 'tests', label: 'nav.tests', to: '/tests', Icon: FlaskConical },
  { id: 'settings', label: 'nav.settings', to: '/settings', Icon: Settings },
] as const

export function QuickActionsDialog({
  open,
  onOpenChange,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
}) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const [query, setQuery] = useState('')
  const normalizedQuery = query.trim().toLocaleLowerCase()

  const actions = useMemo(
    () =>
      QUICK_ACTIONS.filter(({ label }) =>
        t(label).toLocaleLowerCase().includes(normalizedQuery),
      ),
    [normalizedQuery, t],
  )

  const changeOpen = (nextOpen: boolean) => {
    if (!nextOpen) setQuery('')
    onOpenChange(nextOpen)
  }

  const run = (to: string) => {
    changeOpen(false)
    navigate(to)
  }

  return (
    <Dialog open={open} onOpenChange={changeOpen}>
      <DialogContent size="sm" aria-describedby={undefined}>
        <DialogHeader>
          <DialogTitle>{t('quickActions.title')}</DialogTitle>
        </DialogHeader>
        <DialogBody className="space-y-3">
          <div className="relative">
            <Search
              className="pointer-events-none absolute top-1/2 size-4 -translate-y-1/2 text-muted-foreground [inset-inline-start:0.75rem]"
              aria-hidden="true"
            />
            <Input
              autoFocus
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder={t('quickActions.search')}
              aria-label={t('quickActions.search')}
              className="ps-10"
            />
          </div>

          {actions.length ? (
            <ul className="max-h-[min(50vh,24rem)] space-y-1 overflow-y-auto scrollbar-thin" aria-label={t('quickActions.results')}>
              {actions.map(({ id, label, to, Icon }) => (
                <li key={id}>
                  <button
                    type="button"
                    onClick={() => run(to)}
                    className={cn(
                      'group flex min-h-11 w-full items-center gap-3 rounded-lg px-3 text-start text-sm transition-colors',
                      'text-muted-foreground hover:bg-muted hover:text-foreground',
                      'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                    )}
                  >
                    <span className="grid size-8 shrink-0 place-items-center rounded-full bg-muted text-foreground">
                      <Icon className="size-4" aria-hidden="true" />
                    </span>
                    <span className="min-w-0 flex-1 truncate font-medium">{t(label)}</span>
                    <ArrowRight
                      className="icon-directional size-4 shrink-0 opacity-0 transition-opacity group-hover:opacity-70 group-focus-visible:opacity-70"
                      aria-hidden="true"
                    />
                  </button>
                </li>
              ))}
            </ul>
          ) : (
            <p className="rounded-lg bg-muted px-3 py-5 text-center text-sm text-muted-foreground" role="status">
              {t('quickActions.noResults')}
            </p>
          )}
          <p className="border-t border-border/70 pt-3 text-2xs text-muted-foreground">
            {t('quickActions.hint')}
          </p>
        </DialogBody>
      </DialogContent>
    </Dialog>
  )
}
