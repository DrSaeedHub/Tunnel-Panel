import { useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { AlertTriangle } from 'lucide-react'

import { ApiError, api } from '@/lib/api'
import { tunnelFieldLabel } from '@/lib/fieldLabels'
import {
  TunnelType,
  type Capabilities,
  type CreateResponse,
  type InterfacesResponse,
  type PairedPoolHint,
  type PoolResponse,
  type PreviewResponse,
  type SettingsResponse,
  type TunnelListResponse,
  type Tunnel,
  type TunnelInput,
} from '@/lib/types'
import { useToast } from '@/providers/ToastProvider'
import { describeError } from '../ui/feedback'
import { verificationFailures, verificationPassed } from '@/lib/verification'
import { Button } from '../ui/button'
import { Checkbox, Field, Input, Select } from '../ui/form'
import { DisclosurePanel } from '../ui/disclosure'
import { Dialog, DialogBody, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '../ui/overlay'
import { tunnelLabel } from '@/lib/format'
import { SideSelector } from './SideSelector'
import { PreviewPanel } from './PreviewPanel'
import {
  QuotaDraftFields,
  applyQuotaDrafts,
  draftFromStatus,
  emptyQuotaDraft,
  tunnelQuota,
  useQuotaStatuses,
  type QuotaDraft,
} from '../quota/TrafficLimit'
import { InheritedNumberField } from './InheritedField'
import { AdvancedSection } from './tunnelForm/AdvancedSection'
import { EndpointsSection } from './tunnelForm/EndpointsSection'
import {
  ADVANCED_FIELDS,
  TYPE_SPECIFIC_FIELDS,
  blankOverrides,
  defaultsFrom,
  formFromTunnel,
  nextGreKeys,
  numberOf,
  randomGreKey,
  resetTypeSpecificFields,
  toPatch,
  typeSpecificFieldApplies,
  type FormState,
} from './tunnelForm/model'

export {
  nextGreKeys,
  randomGreKey,
  resetTypeSpecificFields,
  toPatch,
  typeSpecificFieldApplies,
}

export function TunnelFormDialog({
  open,
  onOpenChange,
  tunnel,
  initial,
  initialPool,
  onCreated,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  /** Present when editing; absent when creating. */
  tunnel?: Tunnel
  /** A prefilled payload, as the pairing-code import produces. */
  initial?: TunnelInput
  /**
   * What the same import found out about the pool the other end allocated
   * from: whether this server has that range, and what to create if it does
   * not.
   */
  initialPool?: PairedPoolHint
  onCreated?: (created: Tunnel) => void
}) {
  const { t } = useTranslation()
  const { toast } = useToast()
  const queryClient = useQueryClient()

  const settingsQuery = useQuery({
    queryKey: ['settings'],
    queryFn: () => api.get<SettingsResponse>('/settings'),
    staleTime: 60_000,
  })
  const capabilitiesQuery = useQuery({
    queryKey: ['system', 'capabilities'],
    queryFn: () => api.get<Capabilities>('/system/capabilities'),
    staleTime: 300_000,
  })
  const poolsQuery = useQuery({
    queryKey: ['pools'],
    queryFn: () => api.get<{ pools: PoolResponse[] }>('/pools'),
    staleTime: 60_000,
  })
  // The tunnels that already exist, for the two things the form can tell an
  // operator before the backend has to refuse anything: which GRE keys are
  // taken, and which tunnel took them.
  const tunnelsQuery = useQuery({
    queryKey: ['tunnels', 'list'],
    queryFn: () => api.get<TunnelListResponse>('/tunnels'),
    staleTime: 30_000,
  })
  // The addresses this server has. A GRE tunnel's local endpoint must be one of
  // them, so these are not a suggestion -- they are the whole of the valid
  // answer, and typing one out of a terminal in another window is work the
  // panel already knows how to save.
  const interfacesQuery = useQuery({
    queryKey: ['system', 'interfaces'],
    queryFn: () => api.get<InterfacesResponse>('/system/interfaces'),
    staleTime: 60_000,
  })

  const settings = settingsQuery.data?.settings ?? {}
  const [form, setForm] = useState<FormState | null>(null)
  const [manualAddressing, setManualAddressing] = useState(false)
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({})
  const [submitError, setSubmitError] = useState<string | null>(null)
  const [force, setForce] = useState(false)
  const [confirmRecreate, setConfirmRecreate] = useState(false)
  const [askingToRecreate, setAskingToRecreate] = useState(false)
  const [advancedOpen, setAdvancedOpen] = useState(false)
  // The traffic limit rides beside the tunnel: saved through its own endpoint
  // after the tunnel lands, which is what lets the create dialog carry a limit
  // for a tunnel that does not exist yet.
  const [quotaDraft, setQuotaDraft] = useState<QuotaDraft | null>(null)
  const quotaStatuses = useQuotaStatuses(open)

  // The form is seeded once per opening, from the tunnel being edited, from a
  // pairing code, or from the panel's configured defaults.
  useEffect(() => {
    if (!open) {
      setForm(null)
      setFieldErrors({})
      setSubmitError(null)
      setForce(false)
      setConfirmRecreate(false)
      setAskingToRecreate(false)
      setAdvancedOpen(false)
      setQuotaDraft(null)
      return
    }
    if (form) return
    if (tunnel) {
      setForm(formFromTunnel(tunnel))
      setManualAddressing(tunnel.address_pool_id === null)
    } else if (initial) {
      setForm({ ...blankOverrides(), ...initial })
      setManualAddressing(initial.address_pool_id === null && (initial.addresses ?? []).length > 0)
    } else if (settingsQuery.isSuccess) {
      try {
        setForm(defaultsFrom(settings, usedKeys))
        setManualAddressing(false)
      } catch (error) {
        setSubmitError(describeError(error, t).message)
      }
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, tunnel, initial, settingsQuery.isSuccess])

  // The form is seeded before the pools have loaded, from a configured default
  // that may since have been disabled. A disabled pool cannot allocate, so once
  // the pools are known a new tunnel is moved onto the first enabled one. An
  // edited tunnel and a pairing code keep the pool they came with.
  useEffect(() => {
    if (!open || tunnel || initial || manualAddressing) return
    if (!form || !poolsQuery.isSuccess) return
    const pools = poolsQuery.data?.pools ?? []
    const chosen = pools.find((pool) => pool.address_pool_id === form.address_pool_id)
    if (chosen?.is_enabled) return
    const next = pools.find((pool) => pool.is_enabled)?.address_pool_id ?? null
    if (next === form.address_pool_id) return
    setForm((current) => (current ? { ...current, address_pool_id: next } : current))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, tunnel, initial, manualAddressing, form?.address_pool_id, poolsQuery.isSuccess])

  // An error on a field inside the Advanced panel is no use while the panel is
  // closed over it, so a refusal that names one opens it.
  useEffect(() => {
    if (Object.keys(fieldErrors).some((field) => ADVANCED_FIELDS.has(field))) setAdvancedOpen(true)
  }, [fieldErrors])

  const patch = useMemo(() => (form ? toPatch(form, manualAddressing) : null), [form, manualAddressing])

  // The preview is refreshed as the form changes, so what it shows is always
  // the plan for the values currently on screen.
  // Every key a live tunnel already answers to, and which tunnel that is.
  const keyOwners = useMemo(() => {
    const map = new Map<number, Tunnel>()
    for (const entry of tunnelsQuery.data?.tunnels ?? []) {
      if (entry.tunnel.tunnel_id === tunnel?.tunnel_id) continue
      for (const key of [entry.tunnel.ikey, entry.tunnel.okey]) {
        if (key !== null && key !== undefined) map.set(key, entry.tunnel)
      }
    }
    return map
  }, [tunnelsQuery.data, tunnel?.tunnel_id])
  const usedKeys = useMemo(() => new Set(keyOwners.keys()), [keyOwners])

  const previewQuery = useQuery({
    queryKey: ['tunnels', 'preview', patch ? JSON.stringify(patch) : ''],
    queryFn: () =>
      api.post<PreviewResponse>('/tunnels/preview', {
        ...patch,
        ...(tunnel ? { tunnel_id: tunnel.tunnel_id } : {}),
      }),
    enabled: open && Boolean(patch) && Boolean(form?.local_endpoint) && Boolean(form?.remote_endpoint),
    retry: false,
    staleTime: 0,
  })

  const submitMutation = useMutation({
    // The confirmation travels with the request rather than being read from
    // state: it is given and acted on in the same moment, and a state update
    // would not have landed by the time the body is built.
    mutationFn: async (confirmed: boolean) => {
      const body = {
        ...patch,
        force: force || undefined,
        confirm_recreate: confirmed || confirmRecreate || undefined,
      }
      return tunnel
        ? api.patch<CreateResponse>(`/tunnels/${tunnel.tunnel_id}`, body)
        : api.post<CreateResponse>('/tunnels', body)
    },
    onSuccess: async (result) => {
      setAskingToRecreate(false)
      await queryClient.invalidateQueries({ queryKey: ['tunnels'] })
      await queryClient.invalidateQueries({ queryKey: ['monitor'] })

      // Success is reported only once the backend's verification agrees.
      if (!verificationPassed(result.verification)) {
        toast({
          tone: 'error',
          title: tunnel ? t('tunnelForm.updatedTitle') : t('tunnelForm.createdTitle'),
          description: verificationFailures(result.verification).join(' · '),
        })
        setSubmitError(verificationFailures(result.verification).join(' · '))
        return
      }

      // The tunnel is in; now its traffic limit. A failure here must not
      // read as the tunnel failing — the tunnel saved — so it gets its own
      // message.
      if (quotaDraft) {
        try {
          await applyQuotaDrafts([{
            subject: { scope: 'tunnel', tunnel_id: result.tunnel.tunnel_id },
            draft: quotaDraft,
            existing: tunnelQuota(quotaStatuses.data, result.tunnel.tunnel_id),
          }])
          await queryClient.invalidateQueries({ queryKey: ['quota'] })
        } catch (quotaError) {
          toast({
            tone: 'error',
            title: t('quota.title'),
            description: describeError(quotaError, t).message,
          })
        }
      }

      toast({
        tone: 'success',
        title: tunnel ? t('tunnelForm.updatedTitle') : t('tunnelForm.createdTitle'),
        description: t('tunnelForm.createdBody', { name: tunnelLabel(result.tunnel) }),
      })
      onOpenChange(false)
      if (!tunnel) onCreated?.(result.tunnel)
    },
    onError: (error) => {
      setAskingToRecreate(false)
      if (error instanceof ApiError) {
        setFieldErrors(error.fieldErrors)
        setSubmitError(Object.keys(error.fieldErrors).length ? null : describeError(error, t).message)
      } else {
        setSubmitError(describeError(error, t).message)
      }
    },
  })

  if (!form) {
    return (
      <Dialog open={open} onOpenChange={onOpenChange}>
        <DialogContent size="lg">
          <DialogHeader>
            <DialogTitle>{tunnel ? t('tunnelForm.editTitle', { name: tunnelLabel(tunnel) }) : t('tunnelForm.createTitle')}</DialogTitle>
          </DialogHeader>
          <DialogBody>
            {submitError ? (
              <p role="alert" className="text-sm text-danger">{submitError}</p>
            ) : (
              <p className="text-sm text-muted-foreground">{t('states.loading')}</p>
            )}
          </DialogBody>
        </DialogContent>
      </Dialog>
    )
  }

  const set = <K extends keyof FormState>(key: K, value: FormState[K]) =>
    setForm((current) => {
      if (!current) return current
      return { ...current, [key]: value }
    })

  const tunnelTypes = capabilitiesQuery.data?.tunnel_types ?? []
  const persistenceOptions = capabilitiesQuery.data?.persistence ?? []
  const pools = poolsQuery.data?.pools ?? []
  const mtuAdvice = previewQuery.data?.mtu
  const warnings = previewQuery.data?.warnings ?? []
  const requiresRecreate = previewQuery.data?.plan.requires_recreate ?? false
  const recreateReasons = previewQuery.data?.plan.recreate_reasons ?? []
  // A key is the one changed field whose consequence lands somewhere the panel
  // cannot see. The rest of a rebuild is over in seconds; a key that no longer
  // matches the far end leaves a tunnel that comes up and carries nothing.
  const keyIsChanging = (previewQuery.data?.diffs ?? []).some(
    (diff) => diff.field === 'ikey' || diff.field === 'okey',
  )
  // Editing a tunnel is never refused outright. A change the kernel cannot make
  // in place is a change worth explaining before it happens, which is what the
  // confirmation does -- it used to be a checkbox at the foot of a long
  // scrolling form, out of sight of the button it unlocked, so a greyed-out
  // Save was the whole of what an operator saw.
  const mustConfirmRecreate = requiresRecreate && Boolean(tunnel) && !confirmRecreate

  // The field errors that have an input on screen to sit under. The backend
  // also names fields this form has no input for -- the side, the tunnel
  // number, the monitoring overrides, one part of an address -- and the banner
  // used to be hidden whenever any field error came back, so those refusals
  // reached nobody: the form did nothing, and said nothing about why.
  const showsPoolPicker =
    !manualAddressing && (pools.some((pool) => pool.is_enabled) || form.address_pool_id !== null)
  const placedFields = new Set<string>([
    'display_name',
    'tunnel_type_id',
    'local_endpoint',
    'remote_endpoint',
    ...[...ADVANCED_FIELDS].filter(
      (field) =>
        !TYPE_SPECIFIC_FIELDS.has(field) ||
        typeSpecificFieldApplies(field, form.tunnel_type_id),
    ),
    ...(manualAddressing
      ? ['addresses', 'addresses.0.address', 'addresses.0.prefix_length', 'addresses.0.peer_address']
      : []),
    ...(showsPoolPicker ? ['address_pool_id'] : []),
  ])
  const unplacedErrors = Object.entries(fieldErrors).filter(([field]) => !placedFields.has(field))

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent size="xl">
        <DialogHeader>
          <DialogTitle>
            {tunnel ? t('tunnelForm.editTitle', { name: tunnelLabel(tunnel) }) : t('tunnelForm.createTitle')}
          </DialogTitle>
        </DialogHeader>

        <DialogBody className="space-y-4">
          {submitError || unplacedErrors.length ? (
            <div className="rounded-md border border-danger/30 bg-danger-muted px-3 py-2 text-xs text-danger" role="alert">
              {submitError ? <p dir="auto">{submitError}</p> : <p>{t('errors.validation')}</p>}
              {unplacedErrors.length ? (
                <ul className="mt-1 space-y-0.5">
                  {unplacedErrors.map(([field, message]) => (
                    <li key={field}>
                      <span className="font-medium">{tunnelFieldLabel(field, t)}</span>
                      {': '}
                      <span dir="auto">{message}</span>
                    </li>
                  ))}
                </ul>
              ) : null}
            </div>
          ) : null}

          {/* 1 — Type and side */}
          <section className="space-y-3">
            <h3 className="display text-xs font-bold text-muted-foreground">
              {t('tunnelForm.sectionType')}
            </h3>
            <Field
              label={t('tunnel.fields.displayName')}
              description={t('tunnel.help.displayName')}
              error={fieldErrors['display_name']}
            >
              {(props) => (
                <Input
                  {...props}
                  value={form.display_name ?? ''}
                  onChange={(event) => set('display_name', event.target.value)}
                  placeholder={t('tunnel.fields.displayNamePlaceholder')}
                />
              )}
            </Field>
            <div className="grid gap-3 sm:grid-cols-2">
              <Field
                label={t('tunnel.fields.type')}
                description={
                  capabilitiesQuery.data?.iproute2_version
                    ? t('tunnel.iproute2Version', { version: capabilitiesQuery.data.iproute2_version })
                    : undefined
                }
                error={fieldErrors['tunnel_type_id']}
              >
                {(props) => (
                  <Select
                    id={props.id}
                    value={String(form.tunnel_type_id)}
                    onValueChange={(value) => {
                      try {
                        setForm(resetTypeSpecificFields(form, Number(value), usedKeys))
                        setSubmitError(null)
                      } catch (error) {
                        setSubmitError(describeError(error, t).message)
                      }
                    }}
                    // Driven by the backend lookup: more tunnel types are
                    // coming, and none of them should need a frontend change.
                    options={
                      tunnelTypes.length
                        ? tunnelTypes.map((type) => ({
                            value: String(type.tunnel_type_id),
                            label: type.title,
                            disabled:
                              !type.supported &&
                              type.tunnel_type_id !== form.tunnel_type_id,
                            description:
                              type.note || type.state === 'unknown' || type.state === 'unsupported' ? (
                                <>
                                  {type.note ? <span dir="auto">{type.note}</span> : null}
                                  {type.state === 'unknown' ? (
                                    <span>{t('tunnel.capabilityUnknown')}</span>
                                  ) : type.state === 'unsupported' ? (
                                    <span>{t('tunnel.capabilityUnsupported')}</span>
                                  ) : null}
                                </>
                              ) : undefined,
                          }))
                        : [{ value: String(TunnelType.GRE), label: 'GRE' }]
                    }
                  />
                )}
              </Field>

              <SideSelector value={form.tunnel_side_id} onChange={(value) => set('tunnel_side_id', value)} />
            </div>
          </section>

          <EndpointsSection
            form={form}
            set={set}
            manual={manualAddressing}
            onManualChange={setManualAddressing}
            pools={pools}
            pairedPool={initialPool}
            errors={fieldErrors}
            interfaces={interfacesQuery.data?.interfaces ?? []}
          />

          <AdvancedSection
            form={form}
            set={set}
            setForm={setForm}
            fieldErrors={fieldErrors}
            open={advancedOpen}
            onOpenChange={setAdvancedOpen}
            usedKeys={usedKeys}
            keyOwners={keyOwners}
            persistenceOptions={persistenceOptions}
            mtuAdvice={mtuAdvice}
            onKeyGenerationError={(error) =>
              setSubmitError(error === null ? null : describeError(error, t).message)
            }
          />

          {/*
            4 — Monitoring.

            Each field either inherits the global setting or overrides it for
            this tunnel, which is exactly what the nullable column means and
            what monitor.ConfigFor resolves. The switch on each one turns the
            override on and off; clearing it sends null, which is the
            instruction to inherit again.
          */}
          <DisclosurePanel title={t('tunnelForm.sectionMonitoring')} contentClassName="space-y-3">
            <div className="grid gap-3 sm:grid-cols-2">
              <InheritedNumberField
                label={t('diagnostics.ping.interval')}
                inheritedValue={numberOf(settings['monitor.interval_seconds'])}
                unit="s"
                value={form.monitor_interval_seconds}
                onChange={(value) => set('monitor_interval_seconds', value)}
              />
              <InheritedNumberField
                label={t('diagnostics.ping.timeout')}
                inheritedValue={numberOf(settings['monitor.timeout_seconds'])}
                unit="s"
                value={form.monitor_timeout_seconds}
                onChange={(value) => set('monitor_timeout_seconds', value)}
              />
              <InheritedNumberField
                label={t('diagnostics.ping.packetSize')}
                inheritedValue={numberOf(settings['monitor.packet_size'])}
                value={form.monitor_packet_size}
                onChange={(value) => set('monitor_packet_size', value)}
              />
              <InheritedNumberField
                label={t('monitor.loss') + ' · ' + t('monitor.state.Degraded')}
                inheritedValue={numberOf(settings['monitor.degraded_loss_pct'])}
                unit="%"
                value={form.monitor_degraded_loss_percent}
                onChange={(value) => set('monitor_degraded_loss_percent', value)}
              />
              <InheritedNumberField
                label={t('monitor.loss') + ' · ' + t('monitor.state.Down')}
                inheritedValue={numberOf(settings['monitor.down_loss_pct'])}
                unit="%"
                value={form.monitor_down_loss_percent}
                onChange={(value) => set('monitor_down_loss_percent', value)}
              />
              <InheritedNumberField
                label={t('monitor.latency') + ' · ' + t('monitor.state.Degraded')}
                inheritedValue={numberOf(settings['monitor.degraded_rtt_ms'])}
                unit="ms"
                value={form.monitor_degraded_rtt_ms}
                onChange={(value) => set('monitor_degraded_rtt_ms', value)}
              />
            </div>
          </DisclosurePanel>

          {/* Traffic limit. Saved through its own endpoint after the tunnel
              does, so the same section works in the create dialog. */}
          <DisclosurePanel title={t('tunnelForm.sectionTraffic')} contentClassName="space-y-3">
            <p className="text-2xs text-muted-foreground">{t('tunnelForm.helpTraffic')}</p>
            <QuotaDraftFields
              label={t('quota.limit')}
              draft={
                quotaDraft ??
                (tunnel ? draftFromStatus(tunnelQuota(quotaStatuses.data, tunnel.tunnel_id)) : emptyQuotaDraft())
              }
              onChange={setQuotaDraft}
            />
          </DisclosurePanel>

          {/* 5 — Preview */}
          <PreviewPanel
            preview={previewQuery.data}
            isLoading={previewQuery.isFetching}
            error={previewQuery.error}
            onRetry={() => void previewQuery.refetch()}
            defaultOpen={!tunnel}
          />

          {warnings.length ? (
            <div className="space-y-2 rounded-md border border-warn/40 bg-warn-muted p-3">
              {warnings.map((warning) => (
                <p key={warning.code} className="flex items-start gap-2 text-xs">
                  <AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-warn" aria-hidden="true" />
                  <span dir="auto">{warning.message}</span>
                </p>
              ))}
              <label className="flex items-center gap-2 pt-1 text-xs font-medium">
                <Checkbox checked={force} onCheckedChange={(value) => setForce(value === true)} />
                {t('tunnelForm.force')}
              </label>
              <p className="text-2xs text-muted-foreground">{t('tunnelForm.forceHint')}</p>
            </div>
          ) : null}

          {/* Said here as well as at the moment of saving. The rebuild is not a
              reason to refuse the change, but it is a thing worth knowing before
              a button is pressed rather than after. */}
          {requiresRecreate && tunnel ? (
            <p className="flex items-start gap-2 text-xs text-warn">
              <AlertTriangle className="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
              {t('tunnelForm.recreateNotice')}
            </p>
          ) : null}
        </DialogBody>

        <DialogFooter>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            {t('actions.cancel')}
          </Button>
          <Button
            variant="primary"
            loading={submitMutation.isPending}
            onClick={() =>
              mustConfirmRecreate ? setAskingToRecreate(true) : submitMutation.mutate(false)
            }
          >
            {submitMutation.isPending
              ? t('tunnelForm.applying')
              : tunnel
                ? t('tunnelForm.submitEdit')
                : t('tunnelForm.submitCreate')}
          </Button>
        </DialogFooter>
      </DialogContent>

      <RecreateDialog
        open={askingToRecreate}
        onOpenChange={setAskingToRecreate}
        reasons={recreateReasons}
        keyIsChanging={keyIsChanging}
        carryingTraffic={Boolean(tunnel?.is_enabled)}
        pending={submitMutation.isPending}
        onConfirm={() => {
          setConfirmRecreate(true)
          submitMutation.mutate(true)
        }}
      />
    </Dialog>
  )
}

/**
 * What a rebuild is, said before it happens rather than after.
 *
 * The kernel cannot change a tunnel's key, its endpoints or its type on a
 * running interface, so the panel takes the interface down and builds it again.
 * That is worth a sentence and a confirmation, and it used to be a checkbox at
 * the foot of a long scrolling form -- out of sight of the button it unlocked,
 * so what an operator actually met was a Save button that would not click and
 * no stated reason.
 *
 * The key gets a warning of its own because its consequence lands somewhere the
 * panel cannot see. A GRE key identifies the tunnel at both ends; change it on
 * one side only and the interface comes back up looking healthy and carries
 * nothing at all.
 */
function RecreateDialog({
  open,
  onOpenChange,
  reasons,
  keyIsChanging,
  carryingTraffic,
  pending,
  onConfirm,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  reasons: string[]
  keyIsChanging: boolean
  carryingTraffic: boolean
  pending: boolean
  onConfirm: () => void
}) {
  const { t } = useTranslation()

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent size="md">
        <DialogHeader>
          <DialogTitle>{t('tunnelForm.recreateConfirm.title')}</DialogTitle>
        </DialogHeader>
        <DialogBody className="space-y-3">
          <p className="text-sm">{t('tunnelForm.recreateConfirm.body')}</p>

          {reasons.length ? (
            <ul className="space-y-1 rounded-md border border-border bg-muted/40 p-3">
              {reasons.map((reason) => (
                <li key={reason} dir="auto" className="text-2xs text-muted-foreground">
                  {reason}
                </li>
              ))}
            </ul>
          ) : null}

          {carryingTraffic ? (
            <p className="text-xs text-muted-foreground">{t('tunnelForm.recreateConfirm.traffic')}</p>
          ) : null}

          {keyIsChanging ? (
            <p className="flex items-start gap-2 rounded-md border border-warn/40 bg-warn-muted p-3 text-xs">
              <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden="true" />
              {t('tunnelForm.recreateConfirm.keyWarning')}
            </p>
          ) : null}
        </DialogBody>
        <DialogFooter>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            {t('actions.cancel')}
          </Button>
          <Button variant="primary" loading={pending} onClick={onConfirm}>
            {t('tunnelForm.recreateConfirm.confirm')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
