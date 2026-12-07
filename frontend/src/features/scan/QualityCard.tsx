import type { FindingResponse } from '@/api/generated/model'
import { useT, type Messages } from '@/i18n'
import { cn } from '@/lib/utils'

const CATEGORIES = ['performance', 'accessibility', 'bestPractices', 'seo'] as const

const METRICS = [
  { key: 'fcp', label: 'First Contentful Paint' },
  { key: 'lcp', label: 'Largest Contentful Paint' },
  { key: 'tbt', label: 'Total Blocking Time' },
  { key: 'cls', label: 'Cumulative Layout Shift' },
  { key: 'speedIndex', label: 'Speed Index' },
] as const

/** Lighthouse's own bands: 90+ good, 50–89 needs work, below 50 poor. Text label, not color alone. */
function band(t: Messages, score: number) {
  if (score >= 90)
    return { label: t.quality.good, className: 'border-emerald-400/60 text-emerald-300' }
  if (score >= 50)
    return { label: t.quality.needsWork, className: 'border-amber-300/60 text-amber-200' }
  return { label: t.quality.poor, className: 'border-red-400/60 text-red-300' }
}

type Evidence = {
  scores?: Record<string, number>
  metrics?: Record<string, string>
  failing?: Record<string, string[]>
}

/** Performance, accessibility, best practices and SEO, shown apart from the security grade. */
export function QualityCard({ finding }: { finding: FindingResponse }) {
  const t = useT()
  const evidence = finding.evidence as Evidence
  const scores = evidence.scores ?? {}
  const metrics = evidence.metrics ?? {}
  const failing = evidence.failing ?? {}

  return (
    <section
      aria-labelledby="quality-title"
      className="space-y-4 rounded-3xl border bg-card/50 p-6"
    >
      <div className="space-y-1">
        <h2 id="quality-title" className="font-medium tracking-tight">
          {t.quality.title}
        </h2>
        <p className="text-xs text-muted-foreground">{t.quality.subtitle}</p>
      </div>
      <ul className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {CATEGORIES.filter((c) => typeof scores[c] === 'number').map((c) => {
          const score = scores[c]
          const b = band(t, score)
          const label = t.quality.categories[c]
          return (
            <li key={c} className="flex flex-col items-center gap-1 text-center">
              <span
                className={cn(
                  'flex size-14 items-center justify-center rounded-full border-2 font-display text-lg',
                  b.className,
                )}
                aria-label={t.quality.scoreLabel(label, score, b.label)}
              >
                {score}
              </span>
              <span className="text-sm">{label}</span>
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
      {CATEGORIES.filter((c) => failing[c]?.length).map((c) => (
        <details key={c}>
          <summary className="cursor-pointer text-sm font-medium">
            {t.quality.categories[c]}: {t.quality.toFix(failing[c].length)}
          </summary>
          <ul className="mt-2 list-disc space-y-1 pl-5 text-sm text-muted-foreground">
            {failing[c].map((title) => (
              <li key={title}>{title}</li>
            ))}
          </ul>
        </details>
      ))}
    </section>
  )
}
