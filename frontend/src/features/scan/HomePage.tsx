import { zodResolver } from '@hookform/resolvers/zod'
import { useQueryClient } from '@tanstack/react-query'
import {
  ArrowRightIcon,
  BracesIcon,
  CookieIcon,
  GlobeLockIcon,
  KeyRoundIcon,
  Loader2Icon,
  LockIcon,
  MailCheckIcon,
  ScanSearchIcon,
  ShieldAlertIcon,
  type LucideIcon,
} from 'lucide-react'
import { useState } from 'react'
import { useForm } from 'react-hook-form'
import { Link, useNavigate } from 'react-router'
import { getGetScanQueryKey, useCreateScan, useGetPublicConfig } from '@/api/generated'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { useCurrentUser } from '@/features/auth/session'
import { TurnstileWidget } from '@/features/turnstile/TurnstileWidget'
import { cn } from '@/lib/utils'
import { errorMessage } from './errors'
import { GRADE_CLASS, SEVERITY_CLASS } from './labels'
import { scanFormSchema, type ScanFormInput, type ScanFormValues } from './scan-form'

const CHECKS: { icon: LucideIcon; title: string; text: string }[] = [
  {
    icon: LockIcon,
    title: 'TLS e certificado',
    text: 'Versões do protocolo, cifras fracas e validade do certificado.',
  },
  {
    icon: ShieldAlertIcon,
    title: 'Cabeçalhos de segurança',
    text: 'HSTS, CSP, proteção contra clickjacking e versão exposta do servidor.',
  },
  { icon: CookieIcon, title: 'Cookies', text: 'Flags Secure, HttpOnly e SameSite.' },
  {
    icon: MailCheckIcon,
    title: 'E-mail e DNS',
    text: 'SPF, DMARC, DKIM, registro CAA e DNSSEC do domínio.',
  },
  {
    icon: BracesIcon,
    title: 'JavaScript',
    text: 'Bibliotecas com falhas conhecidas e scripts de terceiros sem SRI.',
  },
  {
    icon: KeyRoundIcon,
    title: 'Segredos expostos',
    text: 'Chaves de API, tokens e chaves privadas no código da página.',
  },
]

const STATS = [
  { value: '14', label: 'módulos de verificação' },
  { value: 'A–F', label: 'nota de segurança' },
  { value: '0', label: 'ataques sem domínio verificado' },
]

const SAMPLE = [
  { severity: 'HIGH', label: 'Alta', title: 'Biblioteca JavaScript com falha conhecida' },
  { severity: 'MEDIUM', label: 'Média', title: 'Cabeçalho HSTS ausente' },
  { severity: 'LOW', label: 'Baixa', title: 'Cookie sem o atributo SameSite' },
] as const

/** A static, clearly labeled example of what the report looks like, shown over the radar. */
function SampleReport() {
  return (
    <figure
      aria-label="Exemplo de relatório"
      className="glass relative mx-auto mt-6 max-w-2xl rounded-3xl p-5 text-left sm:p-6"
    >
      <figcaption className="flex items-center justify-between font-mono text-[11px] tracking-[0.14em] text-muted-foreground uppercase">
        <span>Exemplo de relatório</span>
        <span>loja.exemplo.com</span>
      </figcaption>
      <div className="mt-5 flex items-center gap-5">
        <span
          className={cn(
            'flex size-16 shrink-0 items-center justify-center rounded-2xl font-display text-4xl font-light',
            GRADE_CLASS.C,
          )}
        >
          C
        </span>
        <ul className="min-w-0 flex-1 space-y-2.5">
          {SAMPLE.map((f) => (
            <li key={f.title} className="flex items-center gap-3 text-sm">
              <span
                className={cn(
                  'w-14 shrink-0 rounded-full py-0.5 text-center text-[11px] font-medium',
                  SEVERITY_CLASS[f.severity],
                )}
              >
                {f.label}
              </span>
              <span className="truncate">{f.title}</span>
            </li>
          ))}
        </ul>
      </div>
    </figure>
  )
}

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
    <div className="space-y-28">
      <section className="relative -mt-6 flex flex-col items-center text-center">
        <p className="eyebrow">
          <span className="size-1.5 rounded-full bg-emerald-300 shadow-[0_0_8px_rgb(110_231_183)]" />
          Scanner de segurança web
        </p>
        <h1 className="mt-7 max-w-3xl font-display text-5xl leading-[1.02] font-light tracking-[-0.035em] text-balance sm:text-7xl">
          Teste a segurança do seu site.
        </h1>
        <p className="mt-6 max-w-xl text-lg leading-relaxed text-pretty text-muted-foreground">
          Encontre falhas de configuração, bibliotecas vulneráveis e dados expostos antes de um
          atacante. Nota de A a F e relatório em português com a correção de cada problema.
        </p>

        <div className="relative mt-14 w-full">
          {/* Radar: a halftone sphere with a slow sweep, rising behind the URL card. */}
          <div
            aria-hidden
            className="pointer-events-none absolute -top-16 left-1/2 h-[640px] w-[min(1000px,calc(100vw-2rem))] -translate-x-1/2 overflow-hidden"
          >
            <div className="radar w-full">
              <div className="radar-sweep" />
            </div>
            <div className="absolute inset-x-0 bottom-0 h-48 bg-gradient-to-b from-transparent to-background" />
          </div>
          <form
            className="glass relative mx-auto max-w-2xl rounded-3xl p-3 text-left sm:p-4"
            onSubmit={onSubmit}
            noValidate
          >
            <label htmlFor="url" className="sr-only">
              URL da aplicação
            </label>
            <div className="flex flex-col gap-3 sm:flex-row sm:items-center">
              <div className="flex flex-1 items-center gap-3 px-2">
                <ScanSearchIcon className="size-5 shrink-0 text-muted-foreground" aria-hidden />
                <input
                  id="url"
                  type="text"
                  inputMode="url"
                  autoComplete="url"
                  autoFocus
                  placeholder="https://exemplo.com"
                  className="h-12 w-full min-w-0 bg-transparent text-lg outline-none placeholder:text-muted-foreground/70"
                  aria-invalid={fieldError ? true : undefined}
                  aria-describedby={fieldError ? 'url-error' : undefined}
                  {...form.register('url')}
                />
              </div>
              <Button
                type="submit"
                size="lg"
                className="h-12"
                disabled={createScan.isPending || waitingForRobotCheck}
              >
                {createScan.isPending ? (
                  <Loader2Icon className="animate-spin" aria-hidden />
                ) : (
                  <ArrowRightIcon aria-hidden />
                )}
                Analisar
              </Button>
            </div>
            {fieldError && (
              <p id="url-error" className="px-2 pt-2 text-sm text-destructive">
                {fieldError}
              </p>
            )}
            {siteKey && (
              <div className="px-2 pt-3">
                <TurnstileWidget
                  siteKey={siteKey}
                  onToken={setTurnstileToken}
                  resetKey={turnstileReset}
                />
              </div>
            )}
            <div className="mt-3 flex flex-wrap gap-x-5 gap-y-1 border-t border-white/[0.06] px-2 pt-3 text-xs text-muted-foreground">
              <span>Scan passivo</span>
              <span>Nenhum ataque contra o site</span>
              <span>{user ? 'Salvo no seu histórico' : 'Relatório disponível por 7 dias'}</span>
            </div>
          </form>

          {createScan.isError && (
            <Alert variant="destructive" role="alert" className="relative mx-auto mt-4 max-w-2xl">
              <AlertDescription>{errorMessage(createScan.error)}</AlertDescription>
            </Alert>
          )}

          <SampleReport />
        </div>

        <dl className="relative mt-14 grid w-full max-w-3xl grid-cols-3 gap-px overflow-hidden rounded-2xl border border-white/[0.08] bg-white/[0.08] text-center">
          {STATS.map(({ value, label }) => (
            <div key={label} className="bg-background px-3 py-5">
              <dt className="sr-only">{label}</dt>
              <dd className="font-display text-2xl font-light tracking-tight sm:text-3xl">
                {value}
              </dd>
              <dd className="mt-1 text-xs text-muted-foreground">{label}</dd>
            </div>
          ))}
        </dl>
      </section>

      <section aria-labelledby="checks" className="relative space-y-10">
        <div className="mx-auto max-w-2xl space-y-4 text-center">
          <p className="eyebrow">Scan passivo</p>
          <h2
            id="checks"
            className="font-display text-3xl font-light tracking-[-0.03em] sm:text-5xl"
          >
            O que um navegador vê, analisado a fundo.
          </h2>
          <p className="text-muted-foreground">
            Só lemos o que qualquer visitante conseguiria ler. Cada problema vem com explicação,
            risco e a correção pronta para copiar.
          </p>
        </div>
        <ul className="grid gap-px overflow-hidden rounded-3xl border border-white/[0.08] bg-white/[0.08] sm:grid-cols-2 lg:grid-cols-3">
          {CHECKS.map(({ icon: Icon, title, text }) => (
            <li key={title} className="space-y-3 bg-background p-7">
              <Icon className="size-5 text-muted-foreground" aria-hidden />
              <h3 className="font-medium tracking-tight">{title}</h3>
              <p className="text-sm leading-relaxed text-muted-foreground">{text}</p>
            </li>
          ))}
        </ul>
      </section>

      <section className="relative overflow-hidden rounded-3xl border border-white/[0.08] px-6 py-16 text-center sm:px-12">
        <div aria-hidden className="halftone-fine absolute inset-0 opacity-60" />
        <div className="relative mx-auto max-w-2xl space-y-5">
          <GlobeLockIcon className="mx-auto size-7 text-muted-foreground" aria-hidden />
          <h2 className="font-display text-3xl font-light tracking-[-0.03em] sm:text-4xl">
            Quer ir além? Rode o scan ativo.
          </h2>
          <p className="text-muted-foreground">
            Em sites que você prova que são seus: Nuclei e OWASP ZAP procuram injeção, XSS, painéis
            expostos e CVEs. Com duas contas de teste, ele também verifica se um usuário acessa os
            dados de outro.
          </p>
          <div className="flex flex-wrap justify-center gap-3 pt-2">
            <Button asChild size="lg">
              <Link to={user ? '/sites' : '/entrar'}>
                {user ? 'Ir para Meus sites' : 'Entrar para começar'}
              </Link>
            </Button>
            {user && (
              <Button asChild size="lg" variant="outline">
                <Link to="/historico">Ver histórico</Link>
              </Button>
            )}
          </div>
        </div>
      </section>
    </div>
  )
}
