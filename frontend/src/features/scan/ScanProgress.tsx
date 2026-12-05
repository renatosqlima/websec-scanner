import { CheckCircle2Icon, CircleIcon, Loader2Icon } from 'lucide-react'
import { useEffect, useState } from 'react'
import type { ScanResponse } from '@/api/generated/model'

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

export function ScanProgress({ scan }: { scan: ScanResponse }) {
  const elapsed = useElapsedSeconds(scan.createdAt)
  const current = STEPS.findIndex((s) => s.key === scan.status)

  return (
    <section className="mx-auto max-w-2xl space-y-8" aria-busy="true">
      <div className="space-y-2">
        <h1 className="text-2xl font-semibold">Analisando {scan.host}</h1>
        <p className="break-all text-sm text-muted-foreground">{scan.url}</p>
      </div>

      <ol className="space-y-4" aria-label="Progresso do scan">
        {STEPS.map((step, i) => {
          const done = i < current
          const active = i === current
          return (
            <li
              key={step.key}
              className="flex items-center gap-3"
              aria-current={active ? 'step' : undefined}
            >
              {done ? (
                <CheckCircle2Icon className="size-5 text-emerald-600" aria-hidden />
              ) : active ? (
                <Loader2Icon className="size-5 animate-spin" aria-hidden />
              ) : (
                <CircleIcon className="size-5 text-muted-foreground/50" aria-hidden />
              )}
              <span className={active ? 'font-medium' : done ? '' : 'text-muted-foreground'}>
                {step.label}
              </span>
            </li>
          )
        })}
      </ol>

      <p className="text-sm text-muted-foreground" role="status">
        {elapsed}s decorridos. A verificação de TLS costuma levar de 20 segundos a 2 minutos. Você
        pode deixar esta página aberta: ela atualiza sozinha.
      </p>
    </section>
  )
}
