import { Link } from 'react-router'
import { useListScans } from '@/api/generated'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'
import { errorMessage } from './errors'
import { formatDateTime } from './format'
import { GRADE_CLASS } from './labels'

const STATUS_LABEL: Record<string, string> = {
  PENDING: 'Na fila',
  RUNNING: 'Analisando',
  FAILED: 'Falhou',
}

export function HistoryPage() {
  const scans = useListScans()

  return (
    <section className="mx-auto max-w-3xl space-y-6">
      <div className="flex items-center justify-between gap-4">
        <h1 className="text-2xl font-semibold">Histórico</h1>
        <Button asChild size="sm">
          <Link to="/">Novo scan</Link>
        </Button>
      </div>

      {scans.isPending ? (
        <p className="text-muted-foreground">Carregando…</p>
      ) : scans.isError ? (
        <Alert variant="destructive">
          <AlertDescription>{errorMessage(scans.error)}</AlertDescription>
        </Alert>
      ) : scans.data.length === 0 ? (
        <p className="text-sm text-muted-foreground">
          Nenhum scan ainda. Os scans que você fizer com login aparecem aqui.
        </p>
      ) : (
        <ul className="divide-y rounded-lg border">
          {scans.data.map((scan) => (
            <li key={scan.id}>
              <Link
                to={`/scans/${scan.id}`}
                className="flex items-center gap-4 px-4 py-3 hover:bg-muted/50"
              >
                <span
                  className={cn(
                    'flex size-10 shrink-0 items-center justify-center rounded-md text-lg font-bold',
                    scan.grade ? GRADE_CLASS[scan.grade] : 'bg-muted text-muted-foreground',
                  )}
                  aria-label={scan.grade ? `Nota ${scan.grade}` : undefined}
                >
                  {scan.grade ?? '–'}
                </span>
                <span className="min-w-0 flex-1">
                  <span className="flex items-center gap-2">
                    <span className="truncate font-medium">{scan.host}</span>
                    {scan.scheduled && (
                      <span className="shrink-0 rounded-full bg-muted px-2 py-0.5 text-xs text-muted-foreground">
                        agendado
                      </span>
                    )}
                    {scan.authenticated && (
                      <span className="shrink-0 rounded-full bg-muted px-2 py-0.5 text-xs text-muted-foreground">
                        autenticado
                      </span>
                    )}
                  </span>
                  <span className="block truncate text-xs text-muted-foreground">{scan.url}</span>
                </span>
                <span className="text-right text-xs text-muted-foreground">
                  {STATUS_LABEL[scan.status] ?? `${scan.score ?? 0}/100`}
                  <br />
                  {formatDateTime(scan.createdAt)}
                </span>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}
