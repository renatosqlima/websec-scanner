import { Link } from 'react-router'
import type { ScanComparison } from '@/api/generated/model'
import { cn } from '@/lib/utils'
import { evidenceSubject } from './evidence'
import { useT } from '@/i18n'
import { useFormat } from './format'
import { GRADE_CLASS, moduleLabel } from './labels'

/** What changed since the previous scan of the same site: new, fixed and persistent findings. */
export function ScanComparisonCard({ comparison }: { comparison: ScanComparison }) {
  const t = useT()
  const format = useFormat()
  const fixedCount = comparison.fixed.length
  const stats = [
    { key: 'new', label: t.comparison.new(comparison.newCount), value: comparison.newCount },
    { key: 'fixed', label: t.comparison.fixed(fixedCount), value: fixedCount },
    {
      key: 'persistent',
      label: t.comparison.persistent(comparison.persistentCount),
      value: comparison.persistentCount,
    },
  ]

  return (
    <section
      aria-labelledby="comparison-title"
      className="space-y-3 rounded-3xl border bg-card/50 p-6"
    >
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 id="comparison-title" className="font-medium tracking-tight">
          {t.comparison.title}
        </h2>
        <Link
          to={`/scans/${comparison.previousScanId}`}
          className="text-sm text-muted-foreground underline underline-offset-2 hover:text-foreground"
        >
          {t.comparison.seePrevious(format.dateTime(comparison.previousFinishedAt))}
        </Link>
      </div>
      <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
        {comparison.previousGrade && (
          <span className="flex items-center gap-2 text-sm text-muted-foreground">
            {t.comparison.previousGrade}
            <span
              className={cn(
                'flex size-7 items-center justify-center rounded-lg text-sm font-medium',
                GRADE_CLASS[comparison.previousGrade] ?? 'bg-muted',
              )}
            >
              {comparison.previousGrade}
            </span>
          </span>
        )}
        <ul className="flex flex-wrap gap-x-6 gap-y-1" aria-label={t.comparison.statsLabel}>
          {stats.map((stat) => (
            <li key={stat.key} className="text-sm">
              <span className="font-display text-xl">{stat.value}</span> {stat.label}
            </li>
          ))}
        </ul>
      </div>
      {fixedCount > 0 && (
        <details>
          <summary className="cursor-pointer text-sm font-medium">
            {t.comparison.fixedList(fixedCount)}
          </summary>
          <ul className="mt-2 list-disc space-y-1 pl-5 text-sm">
            {comparison.fixed.map((finding) => {
              const subject = evidenceSubject(finding.evidence)
              return (
                <li key={finding.id}>
                  {finding.title}
                  {subject && <code className="ml-2 text-xs">{subject}</code>}
                </li>
              )
            })}
          </ul>
        </details>
      )}
      {comparison.skippedModules.length > 0 && (
        <p className="text-xs text-muted-foreground">
          {t.comparison.skipped(comparison.skippedModules.map((m) => moduleLabel(t, m)).join(', '))}
        </p>
      )}
    </section>
  )
}
