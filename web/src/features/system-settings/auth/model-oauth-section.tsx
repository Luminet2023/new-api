/*
Copyright (C) 2023-2026 QuantumNous

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.

For commercial licensing, please contact support@quantumnous.com
*/
import { zodResolver } from '@hookform/resolvers/zod'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useForm } from 'react-hook-form'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { z } from 'zod'

import { CopyButton } from '@/components/copy-button'
import { ErrorState } from '@/components/error-state'
import { LoadingState } from '@/components/loading-state'
import {
  Form,
  FormControl,
  FormDescription,
  FormField,
  FormItem,
  FormLabel,
  FormMessage,
} from '@/components/ui/form'
import { Input } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { Textarea } from '@/components/ui/textarea'
import {
  SecureVerificationDialog,
  useSecureVerification,
  type ModelOAuthSettings,
} from '@/features/auth/secure-verification'
import { api } from '@/lib/api'
import { handleServerError } from '@/lib/handle-server-error'
import { requireServerSuccess } from '@/lib/server-error-message'

import { FormNavigationGuard } from '../components/form-navigation-guard'
import {
  SettingsForm,
  SettingsSwitchContent,
  SettingsSwitchItem,
} from '../components/settings-form-layout'
import { SettingsPageFormActions } from '../components/settings-page-context'
import { SettingsSection } from '../components/settings-section'

const path = '/api/option/model_oauth'
const queryKey = ['model-oauth-settings']
const schema = z.object({
  enabled: z.boolean(),
  issuer: z.string().trim(),
  audience: z.string().trim(),
  jwks_url: z.string().trim(),
  clientIds: z.string(),
  revocation_ttl_seconds: z.number().int().min(60).max(86430),
})
type FormValues = z.infer<typeof schema>
type SettingsResponse = {
  success: boolean
  message?: string
  data: ModelOAuthSettings
}

function toFormValues(settings: ModelOAuthSettings): FormValues {
  return {
    enabled: settings.enabled,
    issuer: settings.issuer,
    audience: settings.audience,
    jwks_url: settings.jwks_url,
    clientIds: settings.approved_client_ids.join('\n'),
    revocation_ttl_seconds: settings.revocation_ttl_seconds,
  }
}

export function ModelOAuthSection() {
  const query = useQuery({
    queryKey,
    queryFn: async () =>
      requireServerSuccess((await api.get<SettingsResponse>(path)).data).data,
  })

  if (query.isPending) return <LoadingState />
  if (query.isError) return <ErrorState onRetry={() => void query.refetch()} />
  return <ModelOAuthForm settings={query.data} />
}

function ModelOAuthForm(props: { settings: ModelOAuthSettings }) {
  const { t } = useTranslation()
  const queryClient = useQueryClient()
  const verification = useSecureVerification()
  const form = useForm<FormValues>({
    resolver: zodResolver(schema),
    defaultValues: toFormValues(props.settings),
  })
  const { isDirty, isSubmitting } = form.formState
  const onSubmit = async (values: FormValues) => {
    const settings: ModelOAuthSettings = {
      enabled: values.enabled,
      issuer: values.issuer,
      audience: values.audience,
      jwks_url: values.jwks_url,
      approved_client_ids: values.clientIds
        .split('\n')
        .map((id) => id.trim())
        .filter(Boolean),
      revocation_ttl_seconds: values.revocation_ttl_seconds,
    }
    try {
      const proof = await verification.requestVerification({
        scope: 'admin.model_oauth.update',
        context: { settings },
      })
      if (!proof) return

      const response = await api.patch<SettingsResponse>(path, settings, {
        headers: { 'X-Security-Proof': proof.proof_token },
      })
      const saved = requireServerSuccess(response.data).data
      queryClient.setQueryData(queryKey, saved)
      form.reset(toFormValues(saved))
      toast.success(t('Settings updated'))
    } catch (error) {
      handleServerError(error)
    }
  }

  const logoutUrl = new URL(
    '/api/oauth/model/backchannel-logout',
    window.location.origin
  ).href

  return (
    <SettingsSection title={t('OAuth Model Access')}>
      <FormNavigationGuard when={isDirty && !isSubmitting} />
      <div className='flex items-center gap-2'>
        <span>{t('Backchannel logout URL')}</span>
        <code className='min-w-0 break-all'>{logoutUrl}</code>
        <CopyButton value={logoutUrl} />
      </div>
      <Form {...form}>
        <SettingsForm onSubmit={form.handleSubmit(onSubmit)} autoComplete='off'>
          <SettingsPageFormActions
            onSave={form.handleSubmit(onSubmit)}
            onReset={() => form.reset(toFormValues(props.settings))}
            isSaving={isSubmitting}
            isSaveDisabled={!isDirty}
            isResetDisabled={!isDirty}
          />
          <FormField
            control={form.control}
            name='enabled'
            render={({ field }) => (
              <SettingsSwitchItem>
                <SettingsSwitchContent>
                  <FormLabel>{t('Enable OAuth model access')}</FormLabel>
                  <FormDescription>
                    {t(
                      'Allow approved OAuth clients to call the model API with an access token'
                    )}
                  </FormDescription>
                </SettingsSwitchContent>
                <FormControl>
                  <Switch
                    checked={field.value}
                    onCheckedChange={field.onChange}
                    disabled={isSubmitting}
                  />
                </FormControl>
              </SettingsSwitchItem>
            )}
          />
          {(
            [
              [
                'issuer',
                t('Issuer URL'),
                'https://auth.luminet.cn/realms/prod',
              ],
              ['audience', t('OAuth audience'), 'new-api'],
              ['jwks_url', t('JWKS URL override'), ''],
            ] as const
          ).map(([name, label, placeholder]) => (
            <FormField
              key={name}
              control={form.control}
              name={name}
              render={({ field }) => (
                <FormItem>
                  <FormLabel>{label}</FormLabel>
                  <FormControl>
                    <Input
                      {...field}
                      placeholder={placeholder}
                      disabled={isSubmitting}
                    />
                  </FormControl>
                  {name === 'jwks_url' && (
                    <FormDescription>
                      {t('Leave empty to use the issuer discovery document')}
                    </FormDescription>
                  )}
                  <FormMessage />
                </FormItem>
              )}
            />
          ))}
          <FormField
            control={form.control}
            name='clientIds'
            render={({ field }) => (
              <FormItem>
                <FormLabel>{t('Approved OAuth client IDs')}</FormLabel>
                <FormControl>
                  <Textarea
                    {...field}
                    rows={3}
                    spellCheck={false}
                    disabled={isSubmitting}
                  />
                </FormControl>
                <FormDescription>
                  {t('Enter one client ID per line')}
                </FormDescription>
                <FormMessage />
              </FormItem>
            )}
          />
          <FormField
            control={form.control}
            name='revocation_ttl_seconds'
            render={({ field }) => (
              <FormItem>
                <FormLabel>{t('Revocation TTL (seconds)')}</FormLabel>
                <FormControl>
                  <Input
                    {...field}
                    type='number'
                    min={60}
                    max={86430}
                    disabled={isSubmitting}
                    onChange={(event) =>
                      field.onChange(event.target.valueAsNumber)
                    }
                  />
                </FormControl>
                <FormDescription>
                  {t(
                    'Set to the maximum access token lifetime plus 30 seconds'
                  )}
                </FormDescription>
                <FormMessage />
              </FormItem>
            )}
          />
        </SettingsForm>
      </Form>
      <SecureVerificationDialog {...verification.dialogProps} />
    </SettingsSection>
  )
}
