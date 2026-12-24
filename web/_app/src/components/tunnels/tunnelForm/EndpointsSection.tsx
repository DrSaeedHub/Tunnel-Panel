import { useMemo } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQueryClient } from '@tanstack/react-query'

import { api } from '@/lib/api'
import { cn } from '@/lib/utils'
import type {
  HostInterface,
  PairedPoolHint,
  PoolResponse,
} from '@/lib/types'
import { useToast } from '@/providers/ToastProvider'
import { describeError } from '../../ui/feedback'
import { Button } from '../../ui/button'
import { Field, Select, TechnicalInput } from '../../ui/form'
import { Badge } from '../../ui/feedback'
import { Technical } from '../../ui/technical'
import type { FormSet, FormState } from './model'

export function EndpointsSection({
  form,
  set,
  manual,
  onManualChange,
  pools,
  pairedPool,
  errors,
  interfaces,
}: {
  form: FormState
  set: FormSet
  manual: boolean
  onManualChange: (value: boolean) => void
  pools: PoolResponse[]
  pairedPool?: PairedPoolHint
  errors: Record<string, string>
  interfaces: HostInterface[]
}) {
  const { t } = useTranslation()

  return (
    <section className="space-y-3">
      <h3 className="display text-xs font-bold text-muted-foreground">
        {t('tunnelForm.sectionEndpoints')}
      </h3>
      <div className="grid gap-3 sm:grid-cols-2">
        <Field
          label={t('tunnel.fields.localEndpoint')}
          description={t('tunnel.help.localEndpoint')}
          error={errors['local_endpoint']}
          required
        >
          {(props) => (
            <div className="space-y-1.5">
              <TechnicalInput
                {...props}
                value={form.local_endpoint}
                onChange={(event) => set('local_endpoint', event.target.value)}
                placeholder="203.0.113.10"
              />
              <LocalAddressPicker
                interfaces={interfaces}
                selected={form.local_endpoint}
                onPick={(address) => set('local_endpoint', address)}
              />
            </div>
          )}
        </Field>
        <Field
          label={t('tunnel.fields.remoteEndpoint')}
          description={t('tunnel.help.remoteEndpoint')}
          error={errors['remote_endpoint']}
          required
        >
          {(props) => (
            <TechnicalInput
              {...props}
              value={form.remote_endpoint}
              onChange={(event) => set('remote_endpoint', event.target.value)}
              placeholder="198.51.100.20"
            />
          )}
        </Field>
      </div>

      <AddressingSection
        form={form}
        set={set}
        manual={manual}
        onManualChange={onManualChange}
        pools={pools}
        pairedPool={pairedPool}
        errors={errors}
      />
    </section>
  )
}

function AddressingSection({
  form,
  set,
  manual,
  onManualChange,
  pools,
  pairedPool,
  errors,
}: {
  form: FormState
  set: FormSet
  manual: boolean
  onManualChange: (value: boolean) => void
  pools: PoolResponse[]
  pairedPool?: PairedPoolHint
  errors: Record<string, string>
}) {
  const { t } = useTranslation()
  const primary = form.addresses[0]
  const defaultPoolId = pools.find((pool) => pool.is_enabled)?.address_pool_id ?? null

  return (
    <div className="space-y-3 rounded-md border border-border p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-xs font-medium">{t('tunnelForm.addressing.mode')}</span>
        <div className="inline-flex rounded-full border border-border/60 bg-surface-sunken p-0.5 text-2xs">
          {(
            [
              [false, 'tunnelForm.addressing.automatic'],
              [true, 'tunnelForm.addressing.manual'],
            ] as const
          ).map(([value, labelKey]) => (
            <button
              key={String(value)}
              type="button"
              aria-pressed={manual === value}
              onClick={() => {
                onManualChange(value)
                if (value) {
                  set('address_pool_id', null)
                } else {
                  set('addresses', [])
                  set('address_pool_id', defaultPoolId)
                }
              }}
              className={
                manual === value
                  ? 'rounded-full bg-ink px-2.5 py-1 font-medium text-ink-foreground shadow-sm'
                  : 'rounded-full px-2.5 py-1 text-muted-foreground hover:text-foreground'
              }
            >
              {t(labelKey)}
            </button>
          ))}
        </div>
      </div>

      {manual ? (
        <div className="grid gap-3 sm:grid-cols-3">
          <Field
            label={t('tunnel.fields.address')}
            error={errors['addresses'] ?? errors['addresses.0.address']}
            required
          >
            {(props) => (
              <TechnicalInput
                {...props}
                value={primary?.address ?? ''}
                onChange={(event) =>
                  set('addresses', [
                    {
                      address: event.target.value,
                      prefix_length: primary?.prefix_length ?? 30,
                      peer_address: primary?.peer_address,
                      is_primary: true,
                    },
                  ])
                }
                placeholder="10.77.0.1"
              />
            )}
          </Field>
          <Field label={t('tunnel.fields.prefixLength')} error={errors['addresses.0.prefix_length']}>
            {(props) => (
              <TechnicalInput
                {...props}
                inputMode="numeric"
                value={primary?.prefix_length ?? 30}
                onChange={(event) =>
                  set('addresses', [
                    {
                      address: primary?.address ?? '',
                      prefix_length: Number(event.target.value),
                      peer_address: primary?.peer_address,
                      is_primary: true,
                    },
                  ])
                }
              />
            )}
          </Field>
          <Field label={t('tunnel.fields.peerAddress')} error={errors['addresses.0.peer_address']}>
            {(props) => (
              <TechnicalInput
                {...props}
                value={primary?.peer_address ?? ''}
                onChange={(event) =>
                  set('addresses', [
                    {
                      address: primary?.address ?? '',
                      prefix_length: primary?.prefix_length ?? 30,
                      peer_address: event.target.value,
                      is_primary: true,
                    },
                  ])
                }
                placeholder="10.77.0.2"
              />
            )}
          </Field>
        </div>
      ) : pools.some((pool) => pool.is_enabled) || form.address_pool_id !== null ? (
        <Field label={t('tunnelForm.addressing.pool')} error={errors['address_pool_id']}>
          {(props) => (
            <Select
              id={props.id}
              value={String(form.address_pool_id ?? defaultPoolId ?? '')}
              onValueChange={(value) => {
                // A different pool means the addresses on screen belong to the
                // old subnet. Sending them again would keep that subnet; an
                // explicit empty list lets the backend allocate afresh.
                set('addresses', [])
                set('address_pool_id', Number(value))
              }}
              options={pools.map((pool) => ({
                value: String(pool.address_pool_id),
                label: (
                  <span className="flex items-center gap-2">
                    <span>{pool.address_pool_title}</span>
                    <Technical className="text-2xs text-muted-foreground">{pool.cidr}</Technical>
                    {pool.is_public_range ? <Badge tone="warn">{t('settings.pools.publicRange')}</Badge> : null}
                  </span>
                ),
                description: t('settings.pools.capacity', {
                  used: pool.in_use,
                  total: pool.capacity.capacity,
                }),
                disabled: !pool.is_enabled,
              }))}
            />
          )}
        </Field>
      ) : (
        <p className="text-xs text-muted-foreground">{t('tunnelForm.addressing.noPools')}</p>
      )}

      <PairedPoolOffer
        hint={pairedPool}
        pools={pools}
        onAdopted={(poolId) => {
          onManualChange(false)
          set('address_pool_id', poolId)
        }}
      />

      {!manual && primary?.address ? (
        <p className="text-xs text-muted-foreground">
          {t('tunnelForm.addressing.pinned')}{' '}
          <Technical>
            {primary.address}/{primary.prefix_length}
          </Technical>
          {primary.peer_address ? (
            <>
              {' → '}
              <Technical>{primary.peer_address}</Technical>
            </>
          ) : null}
        </p>
      ) : null}
    </div>
  )
}

function PairedPoolOffer({
  hint,
  pools,
  onAdopted,
}: {
  hint?: PairedPoolHint
  pools: PoolResponse[]
  onAdopted: (poolId: number) => void
}) {
  const { t } = useTranslation()
  const { toast } = useToast()
  const queryClient = useQueryClient()

  const local = pools.find((pool) => pool.cidr === hint?.cidr)

  const adoptMutation = useMutation({
    mutationFn: async () => {
      const body = {
        address_pool_title: hint?.address_pool_title || hint?.cidr || '',
        cidr: hint?.cidr ?? '',
        prefix_length: hint?.prefix_length || undefined,
        is_enabled: true,
      }
      return local
        ? api.put<PoolResponse>(`/pools/${local.address_pool_id}`, {
            ...body,
            address_pool_title: local.address_pool_title,
            prefix_length: local.prefix_length,
            description: local.description,
          })
        : api.post<PoolResponse>('/pools', body)
    },
    onSuccess: async (pool) => {
      await queryClient.invalidateQueries({ queryKey: ['pools'] })
      onAdopted(pool.address_pool_id)
    },
    onError: (error) => {
      const described = describeError(error, t)
      toast({ tone: 'error', title: t('tunnelForm.addressing.pairedPoolAction'), description: described.message })
    },
  })

  if (!hint || hint.status === 'matched' || local?.is_enabled) return null

  return (
    <div className="space-y-2 rounded-md border border-warn/40 bg-warn/5 p-3">
      <p className="text-xs">
        {t(local ? 'tunnelForm.addressing.pairedPoolDisabled' : 'tunnelForm.addressing.pairedPoolMissing')}{' '}
        <Technical>{hint.cidr}</Technical>
      </p>
      <p className="text-2xs text-muted-foreground">{t('tunnelForm.addressing.pairedPoolFallback')}</p>
      <Button
        type="button"
        size="sm"
        variant="secondary"
        loading={adoptMutation.isPending}
        onClick={() => adoptMutation.mutate()}
      >
        {t(local ? 'tunnelForm.addressing.pairedPoolEnable' : 'tunnelForm.addressing.pairedPoolCreate')}
      </Button>
    </div>
  )
}

function LocalAddressPicker({
  interfaces,
  selected,
  onPick,
}: {
  interfaces: HostInterface[]
  selected: string
  onPick: (address: string) => void
}) {
  const { t } = useTranslation()

  const addresses = useMemo(() => {
    const seen = new Set<string>()
    const out: { address: string; iface: string; routable: boolean }[] = []
    for (const iface of interfaces) {
      for (const entry of iface.addresses ?? []) {
        const address = entry.address.split('/')[0]
        if (!address || seen.has(address) || !isOfferableAddress(address)) continue
        seen.add(address)
        out.push({ address, iface: iface.name, routable: isRoutableAddress(address) })
      }
    }
    return out.sort((a, b) => Number(b.routable) - Number(a.routable))
  }, [interfaces])

  if (!addresses.length) return null

  return (
    <div className="flex flex-wrap items-center gap-1.5">
      {addresses.map((entry) => (
        <button
          key={entry.address}
          type="button"
          onClick={() => onPick(entry.address)}
          aria-pressed={selected === entry.address}
          title={entry.iface}
          className={cn(
            'inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-2xs transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
            selected === entry.address
              ? 'bg-ink text-ink-foreground'
              : 'bg-muted text-muted-foreground hover:text-foreground',
          )}
        >
          <Technical className="text-2xs">{entry.address}</Technical>
          {!entry.routable ? (
            <span className="opacity-70">{t('tunnelForm.privateAddress')}</span>
          ) : null}
        </button>
      ))}
    </div>
  )
}

function isOfferableAddress(address: string): boolean {
  if (address.startsWith('127.') || address === '::1') return false
  if (address.startsWith('169.254.')) return false
  if (address.toLowerCase().startsWith('fe80')) return false
  return true
}

function isRoutableAddress(address: string): boolean {
  const parts = address.split('.')
  if (parts.length === 4) {
    const [a, b] = parts.map(Number)
    if (a === 10) return false
    if (a === 172 && b >= 16 && b <= 31) return false
    if (a === 192 && b === 168) return false
    if (a === 100 && b >= 64 && b <= 127) return false
    return true
  }
  const lower = address.toLowerCase()
  return !(lower.startsWith('fc') || lower.startsWith('fd'))
}
