import { Link } from 'react-router'
import { useListScans } from '@/api/generated'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'
import { errorMessage } from './errors'
import { useT } from '@/i18n'
import { useFormat } from './format'
import { GRADE_CLASS } from './labels'

export function HistoryPage() {
  const t = useT()
  const format = useFormat()
  const scans = useListScans()

  return (
    <section className="mx-auto max-w-3xl space-y-6">
      <div className="flex items-center justify-between gap-4">
        <h1 className="page-title">{t.history.title}</h1>
        <Button asChild size="sm">
          <Link to="/">{t.common.newScan}</Link>
        </Button>
      </div>

      {scans.isPending ? (
        <p className="text-muted-foreground">{t.common.loading}</p>
      ) : scans.isError ? (
        <Alert variant="destructive">
          <AlertDescription>{errorMessage(scans.error)}</AlertDescription>
        </Alert>
      ) : scans.data.length === 0 ? (
        <p className="text-sm text-muted-foreground">{t.history.empty}</p>
      ) : (
        <ul className="divide-y overflow-hidden rounded-3xl border bg-card/50">
          {scans.data.map((scan) => (
            <li key={scan.id}>
              <Link
                to={`/scans/${scan.id}`}
                className="flex items-center gap-4 px-5 py-4 transition-colors hover:bg-white/[0.04]"
              >
                <span
                  className={cn(
                    'flex size-10 shrink-0 items-center justify-center rounded-xl font-display text-lg font-normal',
                    scan.grade ? GRADE_CLASS[scan.grade] : 'bg-muted text-muted-foreground',
                  )}
                  aria-label={scan.grade ? t.report.grade(scan.grade) : undefined}
                >
                  {scan.grade ?? '–'}
                </span>
                <span className="min-w-0 flex-1">
                  <span className="flex items-center gap-2">
                    <span className="truncate font-medium">{scan.host}</span>
                    {scan.scheduled && (
                      <span className="shrink-0 rounded-full bg-muted px-2 py-0.5 text-xs text-muted-foreground">
                        {t.history.scheduled}
                      </span>
                    )}
                    {scan.authenticated && (
                      <span className="shrink-0 rounded-full bg-muted px-2 py-0.5 text-xs text-muted-foreground">
                        {t.history.authenticated}
                      </span>
                    )}
                  </span>
                  <span className="block truncate text-xs text-muted-foreground">{scan.url}</span>
                </span>
                <span className="text-right text-xs text-muted-foreground">
                  {t.history.status[scan.status] ?? `${scan.score ?? 0}/100`}
                  <br />
                  {format.dateTime(scan.createdAt)}
                </span>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}
