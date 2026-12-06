import { CheckCircle2Icon, CircleIcon, Loader2Icon, XCircleIcon } from 'lucide-react'
import { useEffect, useState } from 'react'
import type { ScanResponse } from '@/api/generated/model'
import { MODULE_LABEL } from './labels'
import type { ModuleProgress } from './use-scan-events'

const STEPS = [
  { key: 'PENDING', label: 'Na fila' },
  { key: 'RUNNING', label: 'Analisando o site' },
  { key: 'COMPLETED', label: 'Montando o relatório' },
] as const

function useElapsedSeconds(since: string) {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(id)
  }, [])
  return Math.max(0, Math.floor((now - new Date(since).getTime()) / 1000))
}

export function ScanProgress({
  scan,
  modules = [],
}: {
  scan: ScanResponse
  modules?: ModuleProgress[]
}) {
  const elapsed = useElapsedSeconds(scan.createdAt)
  const current = STEPS.findIndex((s) => s.key === scan.status)

  return (
    <section className="mx-auto max-w-2xl space-y-10" aria-busy="true">
      <div className="space-y-4">
        <p className="eyebrow">
          <span className="size-1.5 animate-pulse rounded-full bg-white" />
          Em andamento
        </p>
        <h1 className="page-title">Analisando {scan.host}</h1>
        <p className="font-mono text-sm break-all text-muted-foreground">{scan.url}</p>
      </div>

      <ol className="glass space-y-4 rounded-3xl p-6 sm:p-7" aria-label="Progresso do scan">
        {STEPS.map((step, i) => {
          const done = i < current
          const active = i === current
          return (
            <li
              key={step.key}
              className="flex flex-wrap items-center gap-3"
              aria-current={active ? 'step' : undefined}
            >
              {done ? (
                <CheckCircle2Icon className="size-5 text-emerald-300" aria-hidden />
              ) : active ? (
                <Loader2Icon className="size-5 animate-spin" aria-hidden />
              ) : (
                <CircleIcon className="size-5 text-muted-foreground/50" aria-hidden />
              )}
              <span className={active ? 'font-medium' : done ? '' : 'text-muted-foreground'}>
                {step.label}
              </span>
              {step.key === 'RUNNING' && active && modules.length > 0 && (
                <ModuleList modules={modules} />
              )}
            </li>
          )
        })}
      </ol>

      <p className="text-sm text-muted-foreground" role="status">
        {elapsed}s decorridos. Um scan passivo costuma levar de 20 segundos a 2 minutos; um ativo,
        até 30 minutos. Você pode deixar esta página aberta: ela atualiza sozinha.
      </p>
    </section>
  )
}

/** Live module states from the event stream: which checks are done, running or still to come. */
function ModuleList({ modules }: { modules: ModuleProgress[] }) {
  const finished = modules.filter((m) => m.state === 'DONE' || m.state === 'FAILED').length
  return (
    <div className="basis-full space-y-2 pl-8">
      <p className="text-sm text-muted-foreground">
        {finished} de {modules.length} verificações concluídas
      </p>
      <ul className="space-y-1.5 text-sm" aria-label="Verificações">
        {modules.map((m) => (
          <li key={m.id} className="flex items-center gap-2">
            {m.state === 'DONE' ? (
              <CheckCircle2Icon className="size-4 text-emerald-300" aria-label="concluída" />
            ) : m.state === 'FAILED' ? (
              <XCircleIcon className="size-4 text-amber-300" aria-label="não concluída" />
            ) : m.state === 'RUNNING' ? (
              <Loader2Icon className="size-4 animate-spin" aria-label="em andamento" />
            ) : (
              <CircleIcon className="size-4 text-muted-foreground/50" aria-label="na fila" />
            )}
            <span className={m.state === 'PENDING' ? 'text-muted-foreground' : ''}>
              {MODULE_LABEL[m.id] ?? m.id}
            </span>
          </li>
        ))}
      </ul>
    </div>
  )
}
