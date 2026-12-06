import { zodResolver } from '@hookform/resolvers/zod'
import { useQueryClient } from '@tanstack/react-query'
import { Loader2Icon, ShieldCheckIcon } from 'lucide-react'
import { useState } from 'react'
import { useForm } from 'react-hook-form'
import { useNavigate } from 'react-router'
import { getGetScanQueryKey, useCreateScan, useGetPublicConfig } from '@/api/generated'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { useCurrentUser } from '@/features/auth/session'
import { TurnstileWidget } from '@/features/turnstile/TurnstileWidget'
import { errorMessage } from './errors'
import { scanFormSchema, type ScanFormInput, type ScanFormValues } from './scan-form'

const CHECKS = [
  'Cabeçalhos de segurança (HSTS, CSP e outros)',
  'Flags dos cookies',
  'Versões de TLS, cifras e certificado',
  'SPF, DMARC e DKIM do domínio',
]

export function HomePage() {
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const config = useGetPublicConfig({ query: { staleTime: Infinity } })
  const { user } = useCurrentUser()
  // Logged-in users skip the anti-robot check (their scans count per account).
  const siteKey = user ? undefined : config.data?.turnstileSiteKey
  const [turnstileToken, setTurnstileToken] = useState<string | null>(null)
  const [turnstileReset, setTurnstileReset] = useState(0)
  const createScan = useCreateScan({
    mutation: {
      // A Turnstile token is single use: ask for a new one after any answer.
      onSettled: () => setTurnstileReset((n) => n + 1),
      onSuccess: (scan) => {
        queryClient.setQueryData(getGetScanQueryKey(scan.id), scan)
        void navigate(`/scans/${scan.id}`)
      },
    },
  })
  const form = useForm<ScanFormInput, unknown, ScanFormValues>({
    resolver: zodResolver(scanFormSchema),
    defaultValues: { url: '' },
  })
  const fieldError = form.formState.errors.url?.message

  const waitingForRobotCheck = config.isPending || (Boolean(siteKey) && !turnstileToken)

  const onSubmit = form.handleSubmit((values) =>
    createScan.mutate({
      data: { url: values.url, type: 'PASSIVE', turnstileToken: turnstileToken ?? undefined },
    }),
  )

  return (
    <section className="mx-auto max-w-2xl space-y-8 pt-6">
      <div className="space-y-3">
        <h1 className="text-3xl font-bold tracking-tight sm:text-4xl">
          Teste a segurança do seu site
        </h1>
        <p className="text-lg text-muted-foreground">
          Informe a URL da aplicação e receba um relatório com o que precisa ser corrigido.
        </p>
      </div>

      <form className="space-y-2" onSubmit={onSubmit} noValidate>
        <label htmlFor="url" className="sr-only">
          URL da aplicação
        </label>
        <div className="flex flex-col gap-2 sm:flex-row">
          <Input
            id="url"
            type="text"
            inputMode="url"
            autoComplete="url"
            autoFocus
            placeholder="https://exemplo.com"
            className="h-11 text-base"
            aria-invalid={fieldError ? true : undefined}
            aria-describedby={fieldError ? 'url-error' : undefined}
            {...form.register('url')}
          />
          <Button
            type="submit"
            className="h-11 px-6"
            disabled={createScan.isPending || waitingForRobotCheck}
          >
            {createScan.isPending && <Loader2Icon className="animate-spin" aria-hidden />}
            Analisar
          </Button>
        </div>
        {fieldError && (
          <p id="url-error" className="text-sm text-destructive">
            {fieldError}
          </p>
        )}
        {siteKey && (
          <TurnstileWidget
            siteKey={siteKey}
            onToken={setTurnstileToken}
            resetKey={turnstileReset}
          />
        )}
      </form>

      {createScan.isError && (
        <Alert variant="destructive" role="alert">
          <AlertDescription>{errorMessage(createScan.error)}</AlertDescription>
        </Alert>
      )}

      <div className="space-y-3 rounded-lg border p-5">
        <h2 className="flex items-center gap-2 font-medium">
          <ShieldCheckIcon className="size-4" aria-hidden />O que é verificado
        </h2>
        <ul className="grid gap-1.5 text-sm text-muted-foreground sm:grid-cols-2">
          {CHECKS.map((check) => (
            <li key={check}>• {check}</li>
          ))}
        </ul>
        <p className="text-xs text-muted-foreground">
          O scan é passivo: só lemos o que um navegador comum veria. Nenhum ataque é feito contra o
          site.{' '}
          {user
            ? 'O relatório fica salvo no seu histórico.'
            : 'O relatório fica disponível por 7 dias; entre com sua conta para guardar o histórico.'}
        </p>
      </div>
    </section>
  )
}
