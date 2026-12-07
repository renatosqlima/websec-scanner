import { zodResolver } from '@hookform/resolvers/zod'
import { KeyRoundIcon, Loader2Icon, TriangleAlertIcon } from 'lucide-react'
import { useId, useMemo } from 'react'
import { useForm, useWatch, type FieldPath } from 'react-hook-form'
import type { CreateScanRequest } from '@/api/generated/model'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import {
  authScanSchema,
  toCreateScanRequest,
  type AuthScanInput,
  type AuthScanValues,
} from './auth-scan-form'
import { useT } from '@/i18n'

type Props = {
  host: string
  pending: boolean
  onSubmit: (request: CreateScanRequest) => void
}

/**
 * Active scan with the access-control check: two test accounts of the site, used only for this
 * scan (sent encrypted to the worker and never stored). Collapsed by default.
 */
export function AuthenticatedScanForm({ host, pending, onSubmit }: Props) {
  const t = useT()
  const a = t.authScan
  const id = useId()
  const schema = useMemo(() => authScanSchema(t, host), [t, host])
  const form = useForm<AuthScanInput, unknown, AuthScanValues>({
    resolver: zodResolver(schema),
    defaultValues: {
      loginType: 'JSON',
      loginUrl: '/api/login',
      usernameField: 'email',
      passwordField: 'password',
      tokenPath: '',
      usernameA: '',
      passwordA: '',
      usernameB: '',
      passwordB: '',
      urls: '',
    },
  })
  const loginType = useWatch({ control: form.control, name: 'loginType' })
  const errors = form.formState.errors

  const field = (name: FieldPath<AuthScanInput>, label: string, type = 'text', hint?: string) => {
    const error = errors[name]?.message
    const inputId = `${id}-${name}`
    return (
      <div className="space-y-1">
        <label htmlFor={inputId} className="text-sm font-medium">
          {label}
        </label>
        <Input
          id={inputId}
          type={type}
          autoComplete={type === 'password' ? 'new-password' : 'off'}
          spellCheck={false}
          aria-invalid={error ? true : undefined}
          aria-describedby={error ? `${inputId}-error` : undefined}
          {...form.register(name)}
        />
        {hint && !error && <p className="text-xs text-muted-foreground">{hint}</p>}
        {error && (
          <p id={`${inputId}-error`} className="text-xs text-destructive">
            {error}
          </p>
        )}
      </div>
    )
  }

  const submit = form.handleSubmit((values) => {
    onSubmit(toCreateScanRequest(host, values))
    // The passwords are not kept in the page after they are sent.
    form.resetField('passwordA')
    form.resetField('passwordB')
  })
  const urlsError = errors.urls?.message

  return (
    <details className="rounded-2xl border p-4 text-sm">
      <summary className="flex cursor-pointer items-center gap-1.5 font-medium">
        <KeyRoundIcon className="size-4" aria-hidden />
        {a.summary}
      </summary>
      <form className="mt-3 space-y-4" onSubmit={submit} noValidate autoComplete="off">
        <p className="text-muted-foreground">{a.intro}</p>
        <Alert variant="destructive">
          <TriangleAlertIcon aria-hidden />
          <AlertDescription>{a.warning}</AlertDescription>
        </Alert>

        <fieldset className="space-y-3">
          <legend className="mb-2 font-medium">{a.login}</legend>
          <div className="flex gap-4" role="radiogroup" aria-label={a.loginType}>
            <label className="flex items-center gap-1.5">
              <input type="radio" value="JSON" {...form.register('loginType')} /> {a.json}
            </label>
            <label className="flex items-center gap-1.5">
              <input type="radio" value="FORM" {...form.register('loginType')} /> {a.form}
            </label>
          </div>
          {field('loginUrl', a.loginUrl, 'text', a.loginUrlHint)}
          <div className="grid gap-3 sm:grid-cols-2">
            {field('usernameField', a.usernameField)}
            {field('passwordField', a.passwordField)}
          </div>
          {loginType === 'JSON' && field('tokenPath', a.tokenPath, 'text', a.tokenPathHint)}
        </fieldset>

        <div className="grid gap-4 sm:grid-cols-2">
          <fieldset className="space-y-3">
            <legend className="mb-2 font-medium">{a.accountA}</legend>
            {field('usernameA', a.username)}
            {field('passwordA', a.password, 'password')}
          </fieldset>
          <fieldset className="space-y-3">
            <legend className="mb-2 font-medium">{a.accountB}</legend>
            {field('usernameB', a.username)}
            {field('passwordB', a.password, 'password')}
          </fieldset>
        </div>

        <div className="space-y-1">
          <label htmlFor={`${id}-urls`} className="font-medium">
            {a.pages}
          </label>
          <textarea
            id={`${id}-urls`}
            rows={4}
            spellCheck={false}
            placeholder={a.pagesPlaceholder}
            className="w-full rounded-xl border bg-white/[0.03] px-3 py-2 font-mono text-xs"
            aria-invalid={urlsError ? true : undefined}
            aria-describedby={`${id}-urls-help`}
            {...form.register('urls')}
          />
          <p
            id={`${id}-urls-help`}
            className={urlsError ? 'text-xs text-destructive' : 'text-xs text-muted-foreground'}
          >
            {urlsError ?? a.pagesHint}
          </p>
        </div>

        <Button type="submit" size="sm" disabled={pending}>
          {pending ? (
            <Loader2Icon className="animate-spin" aria-hidden />
          ) : (
            <KeyRoundIcon aria-hidden />
          )}
          {a.submit}
        </Button>
      </form>
    </details>
  )
}
