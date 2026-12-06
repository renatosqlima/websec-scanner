import { zodResolver } from '@hookform/resolvers/zod'
import { KeyRoundIcon, Loader2Icon, TriangleAlertIcon } from 'lucide-react'
import { useId } from 'react'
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
  const id = useId()
  const form = useForm<AuthScanInput, unknown, AuthScanValues>({
    resolver: zodResolver(authScanSchema(host)),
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
        Scan ativo autenticado (controle de acesso)
      </summary>
      <form className="mt-3 space-y-4" onSubmit={submit} noValidate autoComplete="off">
        <p className="text-muted-foreground">
          Informe duas contas de teste do site. Entramos com cada uma e abrimos as páginas da conta
          A como A, sem login e como B: se outra pessoa enxerga o mesmo conteúdo, há uma falha de
          controle de acesso. Também analisamos o token de login (JWT). As senhas seguem cifradas
          para o scan, são usadas só nele e nunca ficam guardadas.
        </p>
        <Alert variant="destructive">
          <TriangleAlertIcon aria-hidden />
          <AlertDescription>
            Use só contas de teste, nunca as de clientes reais. O ZAP navega e envia ataques logado
            com a conta A: ele evita endereços de sair, excluir e trocar senha ou e-mail, mas pode
            criar ou alterar dados dessa conta.
          </AlertDescription>
        </Alert>

        <fieldset className="space-y-3">
          <legend className="mb-2 font-medium">Login</legend>
          <div className="flex gap-4" role="radiogroup" aria-label="Tipo de login">
            <label className="flex items-center gap-1.5">
              <input type="radio" value="JSON" {...form.register('loginType')} /> JSON (API)
            </label>
            <label className="flex items-center gap-1.5">
              <input type="radio" value="FORM" {...form.register('loginType')} /> Formulário
            </label>
          </div>
          {field(
            'loginUrl',
            'URL de login',
            'text',
            `Recebe um POST. Pode ser só o caminho, como /api/login.`,
          )}
          <div className="grid gap-3 sm:grid-cols-2">
            {field('usernameField', 'Campo do usuário')}
            {field('passwordField', 'Campo da senha')}
          </div>
          {loginType === 'JSON' &&
            field(
              'tokenPath',
              'Caminho do token na resposta (opcional)',
              'text',
              'Ex.: authentication.token, enviado como Bearer. Vazio: a sessão é o cookie.',
            )}
        </fieldset>

        <div className="grid gap-4 sm:grid-cols-2">
          <fieldset className="space-y-3">
            <legend className="mb-2 font-medium">Conta A (dona das páginas)</legend>
            {field('usernameA', 'Usuário')}
            {field('passwordA', 'Senha', 'password')}
          </fieldset>
          <fieldset className="space-y-3">
            <legend className="mb-2 font-medium">Conta B (outra pessoa)</legend>
            {field('usernameB', 'Usuário')}
            {field('passwordB', 'Senha', 'password')}
          </fieldset>
        </div>

        <div className="space-y-1">
          <label htmlFor={`${id}-urls`} className="font-medium">
            Páginas da conta A
          </label>
          <textarea
            id={`${id}-urls`}
            rows={4}
            spellCheck={false}
            placeholder={'/api/pedidos/123\n/conta/enderecos'}
            className="w-full rounded-xl border bg-white/[0.03] px-3 py-2 font-mono text-xs"
            aria-invalid={urlsError ? true : undefined}
            aria-describedby={`${id}-urls-help`}
            {...form.register('urls')}
          />
          <p
            id={`${id}-urls-help`}
            className={urlsError ? 'text-xs text-destructive' : 'text-xs text-muted-foreground'}
          >
            {urlsError ??
              'Uma por linha, até 20, todas deste site. Ex.: o pedido ou o perfil da conta A.'}
          </p>
        </div>

        <Button type="submit" size="sm" disabled={pending}>
          {pending ? (
            <Loader2Icon className="animate-spin" aria-hidden />
          ) : (
            <KeyRoundIcon aria-hidden />
          )}
          Rodar scan ativo autenticado
        </Button>
      </form>
    </details>
  )
}
