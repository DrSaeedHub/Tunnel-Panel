import { useTranslation } from 'react-i18next'

import { Field, Input, Select, TechnicalInput } from '../../ui/form'
import {
  BAREUDP_TUNNEL_TYPES,
  ERSPAN_TUNNEL_TYPES,
  IPV6_TUNNEL_TYPES,
  MAX_ERSPAN_HARDWARE_ID,
  MAX_ERSPAN_INDEX,
  MAX_ENCAP_LIMIT,
  MAX_HOP_LIMIT,
  type FormSet,
  type FormState,
} from './model'

export function TypeSpecificFields({
  form,
  set,
  fieldErrors,
}: {
  form: FormState
  set: FormSet
  fieldErrors: Record<string, string>
}) {
  const { t } = useTranslation()

  return (
    <>
      {IPV6_TUNNEL_TYPES.includes(form.tunnel_type_id) ? (
        <>
          <Field
            label={t('tunnel.fields.hopLimit')}
            description={t('tunnel.help.hopLimit')}
            error={fieldErrors['hop_limit']}
          >
            {(props) => (
              <Input
                {...props}
                type="number"
                inputMode="numeric"
                dir="ltr"
                className="tabular text-start"
                min={0}
                max={MAX_HOP_LIMIT}
                value={form.hop_limit ?? ''}
                onChange={(event) =>
                  set('hop_limit', event.target.value === '' ? null : Number(event.target.value))
                }
              />
            )}
          </Field>

          <Field
            label={t('tunnel.fields.encapLimit')}
            description={t('tunnel.help.encapLimit')}
            error={fieldErrors['encap_limit']}
          >
            {(props) => (
              <Input
                {...props}
                type="number"
                inputMode="numeric"
                dir="ltr"
                className="tabular text-start"
                min={0}
                max={MAX_ENCAP_LIMIT}
                value={form.encap_limit ?? ''}
                onChange={(event) =>
                  set('encap_limit', event.target.value === '' ? null : Number(event.target.value))
                }
              />
            )}
          </Field>

          <Field
            label={t('tunnel.fields.trafficClass')}
            description={t('tunnel.help.trafficClass')}
            error={fieldErrors['traffic_class']}
          >
            {(props) => (
              <TechnicalInput
                {...props}
                value={form.traffic_class ?? ''}
                onChange={(event) => set('traffic_class', event.target.value)}
                placeholder="inherit"
              />
            )}
          </Field>

          <Field
            label={t('tunnel.fields.flowLabel')}
            description={t('tunnel.help.flowLabel')}
            error={fieldErrors['flow_label']}
          >
            {(props) => (
              <TechnicalInput
                {...props}
                value={form.flow_label ?? ''}
                onChange={(event) => set('flow_label', event.target.value)}
                placeholder="inherit"
              />
            )}
          </Field>
        </>
      ) : null}

      {ERSPAN_TUNNEL_TYPES.includes(form.tunnel_type_id) ? (
        <>
          <Field
            label={t('tunnel.fields.erspanVersion')}
            description={t('tunnel.help.erspanVersion')}
            error={fieldErrors['erspan_version']}
          >
            {(props) => (
              <Input
                {...props}
                type="number"
                inputMode="numeric"
                dir="ltr"
                className="tabular text-start"
                min={1}
                max={2}
                value={form.erspan_version ?? ''}
                onChange={(event) =>
                  set('erspan_version', event.target.value === '' ? null : Number(event.target.value))
                }
              />
            )}
          </Field>

          <Field
            label={t('tunnel.fields.erspanIndex')}
            description={t('tunnel.help.erspanIndex')}
            error={fieldErrors['erspan_index']}
          >
            {(props) => (
              <Input
                {...props}
                type="number"
                inputMode="numeric"
                dir="ltr"
                className="tabular text-start"
                min={0}
                max={MAX_ERSPAN_INDEX}
                value={form.erspan_index ?? ''}
                onChange={(event) =>
                  set('erspan_index', event.target.value === '' ? null : Number(event.target.value))
                }
              />
            )}
          </Field>

          <Field
            label={t('tunnel.fields.erspanDirection')}
            description={t('tunnel.help.erspanDirection')}
            error={fieldErrors['erspan_direction']}
          >
            {(props) => (
              <Select
                id={props.id}
                value={form.erspan_direction || 'ingress'}
                onValueChange={(value) => set('erspan_direction', value)}
                options={[
                  { value: 'ingress', label: t('tunnel.erspanDirection.ingress') },
                  { value: 'egress', label: t('tunnel.erspanDirection.egress') },
                ]}
              />
            )}
          </Field>

          <Field
            label={t('tunnel.fields.erspanHardwareId')}
            description={t('tunnel.help.erspanHardwareId')}
            error={fieldErrors['erspan_hardware_id']}
          >
            {(props) => (
              <Input
                {...props}
                type="number"
                inputMode="numeric"
                dir="ltr"
                className="tabular text-start"
                min={0}
                max={MAX_ERSPAN_HARDWARE_ID}
                value={form.erspan_hardware_id ?? ''}
                onChange={(event) =>
                  set('erspan_hardware_id', event.target.value === '' ? null : Number(event.target.value))
                }
              />
            )}
          </Field>
        </>
      ) : null}

      {BAREUDP_TUNNEL_TYPES.includes(form.tunnel_type_id) ? (
        <>
          <Field
            label={t('tunnel.fields.bareudpPort')}
            description={t('tunnel.help.bareudpPort')}
            error={fieldErrors['bareudp_port']}
          >
            {(props) => (
              <Input
                {...props}
                type="number"
                inputMode="numeric"
                dir="ltr"
                className="tabular text-start"
                min={1}
                max={65535}
                value={form.bareudp_port ?? ''}
                onChange={(event) =>
                  set('bareudp_port', event.target.value === '' ? null : Number(event.target.value))
                }
              />
            )}
          </Field>

          <Field
            label={t('tunnel.fields.bareudpSrcPort')}
            description={t('tunnel.help.bareudpSrcPort')}
            error={fieldErrors['bareudp_src_port']}
          >
            {(props) => (
              <Input
                {...props}
                type="number"
                inputMode="numeric"
                dir="ltr"
                className="tabular text-start"
                min={0}
                max={65535}
                value={form.bareudp_src_port ?? ''}
                onChange={(event) =>
                  set('bareudp_src_port', event.target.value === '' ? null : Number(event.target.value))
                }
              />
            )}
          </Field>

          <Field
            label={t('tunnel.fields.bareudpEtherType')}
            description={t('tunnel.help.bareudpEtherType')}
            error={fieldErrors['bareudp_ethertype']}
          >
            {(props) => (
              <TechnicalInput
                {...props}
                value={form.bareudp_ethertype ?? ''}
                onChange={(event) => set('bareudp_ethertype', event.target.value)}
                placeholder="0x88be"
              />
            )}
          </Field>
        </>
      ) : null}
    </>
  )
}
