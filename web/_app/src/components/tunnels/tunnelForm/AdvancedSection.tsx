import { useTranslation } from 'react-i18next'
import { AlertTriangle, Check, Dices, Info } from 'lucide-react'
import type { Dispatch, SetStateAction } from 'react'

import { PersistenceType, type Capabilities, type PreviewResponse, type Tunnel } from '@/lib/types'
import { tunnelLabel } from '@/lib/format'
import { Button } from '../../ui/button'
import { Field, Input, Select, SwitchField, TechnicalInput } from '../../ui/form'
import { DisclosurePanel } from '../../ui/disclosure'
import { Tooltip } from '../../ui/overlay'
import { TypeSpecificFields } from './TypeSpecificFields'
import {
  MAX_FWMARK,
  MAX_QUEUE_LENGTH,
  carriesGreKey,
  isErspanType,
  maxGreKeyFor,
  nextGreKeys,
  persistenceKey,
  randomGreKey,
  type FormSet,
  type FormState,
} from './model'

export function AdvancedSection({
  form,
  set,
  setForm,
  fieldErrors,
  open,
  onOpenChange,
  usedKeys,
  keyOwners,
  persistenceOptions,
  mtuAdvice,
  onKeyGenerationError,
}: {
  form: FormState
  set: FormSet
  setForm: Dispatch<SetStateAction<FormState | null>>
  fieldErrors: Record<string, string>
  open: boolean
  onOpenChange: (open: boolean) => void
  usedKeys: Set<number>
  keyOwners: Map<number, Tunnel>
  persistenceOptions: Capabilities['persistence']
  mtuAdvice: PreviewResponse['mtu'] | undefined
  onKeyGenerationError: (error: unknown | null) => void
}) {
  const { t } = useTranslation()
  const keyOwner = (value: number | null | undefined) =>
    value !== null && value !== undefined ? keyOwners.get(value) : undefined
  // ERSPAN keeps its session id in ten bits; the other GRE variants use the
  // full 32-bit key.
  const keyMax = maxGreKeyFor(form.tunnel_type_id)
  const keyPlaceholder = isErspanType(form.tunnel_type_id) ? '1-1023' : '1-4294967295'

  return (
    <DisclosurePanel
      title={t('tunnelForm.sectionAdvanced')}
      contentClassName="space-y-3"
      open={open}
      onOpenChange={onOpenChange}
    >
      <div className="grid gap-3 sm:grid-cols-2">
        {carriesGreKey(form.tunnel_type_id) ? (
          <>
            <Field
              label={t('tunnel.fields.ikey')}
              description={t('tunnel.help.ikey')}
              error={fieldErrors['ikey']}
            >
              {(props) => {
                const owner = keyOwner(form.ikey)
                return (
                  <div className="space-y-1.5">
                    <div className="flex items-center gap-2">
                      <TechnicalInput
                        {...props}
                        className="flex-1"
                        inputMode="numeric"
                        min={0}
                        max={keyMax}
                        value={form.ikey ?? ''}
                        onChange={(event) => {
                          const raw = event.target.value
                          // Anything that is not a whole number would become
                          // NaN, which JSON.stringify sends as null -- and the
                          // backend reads that as "the key is gone". Ignore it
                          // and let the field keep its value.
                          if (!/^\d*$/.test(raw)) return
                          const value = raw === '' ? null : Number(raw)
                          setForm((current) =>
                            current ? { ...current, ...nextGreKeys(current, 'ikey', value) } : current,
                          )
                        }}
                        placeholder={keyPlaceholder}
                      />
                      <Button
                        type="button"
                        variant="secondary"
                        size="icon"
                        aria-label={t('tunnelForm.randomKey')}
                        title={t('tunnelForm.randomKey')}
                        onClick={() => {
                          let value: number
                          try {
                            value = randomGreKey(usedKeys, keyMax)
                          } catch (error) {
                            onKeyGenerationError(error)
                            return
                          }
                          onKeyGenerationError(null)
                          setForm((current) =>
                            current ? { ...current, ikey: value, okey: value } : current,
                          )
                        }}
                      >
                        <Dices className="size-4" aria-hidden="true" />
                      </Button>
                    </div>
                    {owner ? (
                      <p className="flex items-start gap-1.5 text-2xs text-warn">
                        <AlertTriangle className="mt-0.5 size-3 shrink-0" aria-hidden="true" />
                        {t('tunnelForm.keyInUse', { name: tunnelLabel(owner) })}
                      </p>
                    ) : null}
                  </div>
                )
              }}
            </Field>

            <Field
              label={t('tunnel.fields.okey')}
              description={t('tunnel.help.okey')}
              error={fieldErrors['okey']}
            >
              {(props) => {
                const owner = keyOwner(form.okey)
                return (
                  <div className="space-y-1.5">
                    <TechnicalInput
                      {...props}
                      inputMode="numeric"
                      min={0}
                      max={keyMax}
                      value={form.okey ?? ''}
                      onChange={(event) => {
                        const raw = event.target.value
                        // Same guard as the inbound key: no whole number, no
                        // NaN, no silent erasure on save.
                        if (!/^\d*$/.test(raw)) return
                        const value = raw === '' ? null : Number(raw)
                        setForm((current) =>
                          current ? { ...current, ...nextGreKeys(current, 'okey', value) } : current,
                        )
                      }}
                      placeholder={keyPlaceholder}
                    />
                    {owner ? (
                      <p className="flex items-start gap-1.5 text-2xs text-warn">
                        <AlertTriangle className="mt-0.5 size-3 shrink-0" aria-hidden="true" />
                        {t('tunnelForm.keyInUse', { name: tunnelLabel(owner) })}
                      </p>
                    ) : null}
                  </div>
                )
              }}
            </Field>

            {form.ikey !== form.okey ? (
              <p className="flex items-start gap-2 text-xs text-warn sm:col-span-2">
                <AlertTriangle className="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
                {t('tunnelForm.keysDiffer')}
              </p>
            ) : null}
          </>
        ) : null}

        <MtuField
          value={form.mtu}
          onChange={(value) => set('mtu', value)}
          advice={mtuAdvice}
          error={fieldErrors['mtu']}
        />

        <Field label={t('tunnel.fields.ttl')} description={t('tunnel.help.ttl')} error={fieldErrors['ttl']}>
          {(props) => (
            <TechnicalInput
              {...props}
              inputMode="numeric"
              value={form.ttl}
              onChange={(event) => set('ttl', Number(event.target.value))}
            />
          )}
        </Field>

        <Field label={t('tunnel.fields.tos')} error={fieldErrors['tos']}>
          {(props) => (
            <TechnicalInput
              {...props}
              value={form.tos}
              onChange={(event) => set('tos', event.target.value)}
              placeholder="inherit"
            />
          )}
        </Field>

        <Field
          label={t('tunnel.fields.interfaceName')}
          description={t('tunnel.help.interfaceName')}
          error={fieldErrors['interface_name']}
        >
          {(props) => (
            <TechnicalInput
              {...props}
              value={form.interface_name}
              onChange={(event) => set('interface_name', event.target.value)}
              placeholder="gre-a-0"
            />
          )}
        </Field>

        <Field
          label={t('tunnel.fields.bindDevice')}
          description={t('tunnel.help.bindDevice')}
          error={fieldErrors['bind_device']}
        >
          {(props) => (
            <TechnicalInput
              {...props}
              value={form.bind_device ?? ''}
              onChange={(event) => set('bind_device', event.target.value)}
            />
          )}
        </Field>

        <Field
          label={t('tunnel.fields.fwmark')}
          description={t('tunnel.help.fwmark')}
          error={fieldErrors['fwmark']}
        >
          {(props) => (
            <Input
              {...props}
              type="number"
              inputMode="numeric"
              dir="ltr"
              className="tabular text-start"
              min={0}
              max={MAX_FWMARK}
              value={form.fwmark ?? ''}
              onChange={(event) =>
                set('fwmark', event.target.value === '' ? null : Number(event.target.value))
              }
            />
          )}
        </Field>

        <Field
          label={t('tunnel.fields.txQueueLength')}
          description={t('tunnel.help.txQueueLength')}
          error={fieldErrors['tx_queue_length']}
        >
          {(props) => (
            <Input
              {...props}
              type="number"
              inputMode="numeric"
              dir="ltr"
              className="tabular text-start"
              min={0}
              max={MAX_QUEUE_LENGTH}
              value={form.tx_queue_length ?? ''}
              onChange={(event) =>
                set('tx_queue_length', event.target.value === '' ? null : Number(event.target.value))
              }
            />
          )}
        </Field>

        <TypeSpecificFields form={form} set={set} fieldErrors={fieldErrors} />

        <Field
          label={t('tunnel.fields.persistence')}
          description={t('tunnel.help.persistence')}
          error={fieldErrors['persistence_type_id']}
        >
          {(props) => (
            <Select
              id={props.id}
              value={String(form.persistence_type_id)}
              onValueChange={(value) => set('persistence_type_id', Number(value))}
              options={
                persistenceOptions.length
                  ? persistenceOptions.map((option) => ({
                      value: String(option.persistence_type_id),
                      label: t(`tunnel.persistence.${persistenceKey(option.persistence_type_id)}`),
                      description: option.note ? <span dir="auto">{option.note}</span> : undefined,
                      disabled: !option.available,
                    }))
                  : [{ value: String(PersistenceType.Runtime), label: t('tunnel.persistence.Runtime') }]
              }
            />
          )}
        </Field>
      </div>

      <div className="grid gap-3 sm:grid-cols-2">
        <SwitchField
          label={t('tunnel.fields.inputChecksum')}
          checked={form.has_input_checksum}
          onCheckedChange={(value) => set('has_input_checksum', value)}
        />
        <SwitchField
          label={t('tunnel.fields.outputChecksum')}
          checked={form.has_output_checksum}
          onCheckedChange={(value) => set('has_output_checksum', value)}
        />
        <SwitchField
          label={t('tunnel.fields.inputSequence')}
          checked={form.has_input_sequence}
          onCheckedChange={(value) => set('has_input_sequence', value)}
        />
        <SwitchField
          label={t('tunnel.fields.outputSequence')}
          checked={form.has_output_sequence}
          onCheckedChange={(value) => set('has_output_sequence', value)}
        />
        <SwitchField
          label={t('tunnel.fields.pmtudisc')}
          description={t('tunnel.help.pmtudisc')}
          checked={form.is_path_mtu_discovery}
          onCheckedChange={(value) => set('is_path_mtu_discovery', value)}
        />
        <SwitchField
          label={t('tunnel.fields.ignoreDf')}
          checked={form.is_ignore_df}
          onCheckedChange={(value) => set('is_ignore_df', value)}
        />
      </div>
    </DisclosurePanel>
  )
}

function MtuField({
  value,
  onChange,
  advice,
  error,
}: {
  value: number
  onChange: (value: number) => void
  advice: PreviewResponse['mtu'] | undefined
  error?: string
}) {
  const { t } = useTranslation()
  const mismatched = advice && advice.recommended > 0 && advice.recommended !== value

  return (
    <Field
      label={t('tunnel.fields.mtu')}
      description={t('tunnel.help.mtu')}
      error={error}
      aside={
        advice?.breakdown?.length ? (
          <Tooltip
            content={
              <div className="space-y-0.5">
                <p className="font-medium">{t('tunnelForm.mtuAdvice.breakdown')}</p>
                {(advice.breakdown ?? []).map((term) => (
                  <p key={term.name}>
                    {t('tunnelForm.mtuAdvice.term', {
                      name: t(`tunnelForm.mtuAdvice.terms.${term.name}`, { defaultValue: term.name }),
                      bytes: term.bytes,
                    })}
                  </p>
                ))}
              </div>
            }
          >
            <button
              type="button"
              className="text-muted-foreground hover:text-foreground"
              aria-label={t('tunnelForm.mtuAdvice.breakdown')}
            >
              <Info className="size-3.5" aria-hidden="true" />
            </button>
          </Tooltip>
        ) : null
      }
    >
      {(props) => (
        <div className="space-y-1.5">
          <TechnicalInput
            {...props}
            inputMode="numeric"
            value={value}
            onChange={(event) => onChange(Number(event.target.value))}
          />
          {advice ? (
            advice.recommended <= 0 ? (
              <p className="text-2xs text-muted-foreground">{t('tunnelForm.mtuAdvice.unknownUnderlay')}</p>
            ) : mismatched ? (
              <div className="flex flex-wrap items-center gap-2">
                <p className="text-2xs text-warn">
                  {t('tunnelForm.mtuAdvice.mismatch', { recommended: advice.recommended })}
                </p>
                <Button size="sm" variant="secondary" onClick={() => onChange(advice.recommended)}>
                  {t('tunnelForm.mtuAdvice.useRecommended', { value: advice.recommended })}
                </Button>
              </div>
            ) : (
              <p className="flex items-center gap-1 text-2xs text-ok">
                <Check className="size-3" aria-hidden="true" />
                {t('tunnelForm.mtuAdvice.matches')}
              </p>
            )
          ) : null}
          {advice?.underlay_device ? (
            <p className="text-2xs text-muted-foreground">
              {t('tunnelForm.mtuAdvice.underlay', {
                device: advice.underlay_device,
                mtu: advice.underlay_mtu,
              })}
            </p>
          ) : null}
        </div>
      )}
    </Field>
  )
}
