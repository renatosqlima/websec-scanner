import type { FindingResponse } from '@/api/generated/model'
import { cn } from '@/lib/utils'

const CATEGORIES = [
  { key: 'performance', label: 'Desempenho' },
  { key: 'accessibility', label: 'Acessibilidade' },
  { key: 'bestPractices', label: 'Práticas recomendadas' },
  { key: 'seo', label: 'SEO' },
] as const

const METRICS = [
  { key: 'fcp', label: 'First Contentful Paint' },
  { key: 'lcp', label: 'Largest Contentful Paint' },
  { key: 'tbt', label: 'Total Blocking Time' },
  { key: 'cls', label: 'Cumulative Layout Shift' },
  { key: 'speedIndex', label: 'Speed Index' },
] as const

/** Lighthouse's own bands: 90+ good, 50–89 needs work, below 50 poor. Text label, not color alone. */
function band(score: number) {
  if (score >= 90)
    return { label: 'bom', className: 'border-emerald-600 text-emerald-700 dark:text-emerald-400' }
  if (score >= 50)
    return { label: 'melhorar', className: 'border-amber-500 text-amber-700 dark:text-amber-400' }
  return { label: 'ruim', className: 'border-red-600 text-red-700 dark:text-red-400' }
}

type Evidence = {
  scores?: Record<string, number>
  metrics?: Record<string, string>
  failing?: Record<string, string[]>
}

/** Performance, accessibility, best practices and SEO, shown apart from the security grade. */
export function QualityCard({ finding }: { finding: FindingResponse }) {
  const evidence = finding.evidence as Evidence
  const scores = evidence.scores ?? {}
  const metrics = evidence.metrics ?? {}
  const failing = evidence.failing ?? {}

  return (
    <section aria-labelledby="quality-title" className="space-y-4 rounded-lg border p-4">
      <div className="space-y-1">
        <h2 id="quality-title" className="font-semibold">
          Desempenho e acessibilidade
        </h2>
        <p className="text-xs text-muted-foreground">
          Lighthouse pelo PageSpeed Insights, perfil de celular. Não entra na nota de segurança.
        </p>
      </div>
      <ul className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {CATEGORIES.filter((c) => typeof scores[c.key] === 'number').map((c) => {
          const score = scores[c.key]
          const b = band(score)
          return (
            <li key={c.key} className="flex flex-col items-center gap-1 text-center">
              <span
                className={cn(
                  'flex size-14 items-center justify-center rounded-full border-4 text-lg font-semibold',
                  b.className,
                )}
                aria-label={`${c.label}: ${score} de 100 (${b.label})`}
              >
                {score}
              </span>
              <span className="text-sm">{c.label}</span>
              <span className="text-xs text-muted-foreground">{b.label}</span>
            </li>
          )
        })}
      </ul>
      {Object.keys(metrics).length > 0 && (
        <dl className="grid grid-cols-2 gap-x-4 gap-y-1 text-sm sm:grid-cols-3">
          {METRICS.filter((m) => metrics[m.key]).map((m) => (
            <div key={m.key} className="flex justify-between gap-2 border-b py-1">
              <dt className="text-muted-foreground">{m.label}</dt>
              <dd className="font-medium">{metrics[m.key]}</dd>
            </div>
          ))}
        </dl>
      )}
      {CATEGORIES.filter((c) => failing[c.key]?.length).map((c) => (
        <details key={c.key}>
          <summary className="cursor-pointer text-sm font-medium">
            {c.label}: {failing[c.key].length}{' '}
            {failing[c.key].length === 1 ? 'item a corrigir' : 'itens a corrigir'}
          </summary>
          <ul className="mt-2 list-disc space-y-1 pl-5 text-sm text-muted-foreground">
            {failing[c.key].map((title) => (
              <li key={title}>{title}</li>
            ))}
          </ul>
        </details>
      ))}
    </section>
  )
}
