import { Link } from 'react-router'
import type { ScanComparison } from '@/api/generated/model'
import { cn } from '@/lib/utils'
import { evidenceSubject } from './evidence'
import { formatDateTime } from './format'
import { GRADE_CLASS, MODULE_LABEL } from './labels'

/** What changed since the previous scan of the same site: new, fixed and persistent findings. */
export function ScanComparisonCard({ comparison }: { comparison: ScanComparison }) {
  const fixedCount = comparison.fixed.length
  const stats = [
    { label: comparison.newCount === 1 ? 'novo' : 'novos', value: comparison.newCount },
    { label: fixedCount === 1 ? 'corrigido' : 'corrigidos', value: fixedCount },
    {
      label: comparison.persistentCount === 1 ? 'persistente' : 'persistentes',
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
          Desde o scan anterior
        </h2>
        <Link
          to={`/scans/${comparison.previousScanId}`}
          className="text-sm text-muted-foreground underline underline-offset-2 hover:text-foreground"
        >
          Ver scan de {formatDateTime(comparison.previousFinishedAt)}
        </Link>
      </div>
      <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
        {comparison.previousGrade && (
          <span className="flex items-center gap-2 text-sm text-muted-foreground">
            Nota anterior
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
        <ul
          className="flex flex-wrap gap-x-6 gap-y-1"
          aria-label="Achados em relação ao scan anterior"
        >
          {stats.map((stat) => (
            <li key={stat.label} className="text-sm">
              <span className="font-display text-xl">{stat.value}</span> {stat.label}
            </li>
          ))}
        </ul>
      </div>
      {fixedCount > 0 && (
        <details>
          <summary className="cursor-pointer text-sm font-medium">
            Corrigidos desde o scan anterior ({fixedCount})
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
          Ficaram fora da comparação, porque falharam em um dos dois scans:{' '}
          {comparison.skippedModules.map((m) => MODULE_LABEL[m] ?? m).join(', ')}.
        </p>
      )}
    </section>
  )
}
