import { AlertTriangleIcon } from 'lucide-react'
import { useEffect, useRef, type ReactNode } from 'react'
import { Link, useParams } from 'react-router'
import { useGetScan } from '@/api/generated'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { ApiError } from '@/lib/api-fetch'
import { errorMessage } from './errors'
import { ScanProgress } from './ScanProgress'
import { ScanReport } from './ScanReport'
import { isRunning, POLL_INTERVAL_MS, STREAM_FALLBACK_POLL_MS } from './scan-status'
import { useScanEvents } from './use-scan-events'

export function ScanPage() {
  const { scanId = '' } = useParams()
  const streamOpen = useRef(false)
  const scan = useGetScan(scanId, {
    query: {
      // While the worker is on it: live events, with polling as a safety net (or the only source
      // when the stream is down). Stops once the scan finishes or fails.
      refetchInterval: (query) =>
        isRunning(query.state.data)
          ? streamOpen.current
            ? STREAM_FALLBACK_POLL_MS
            : POLL_INTERVAL_MS
          : false,
      retry: (count, error) => !(error instanceof ApiError && error.status < 500) && count < 2,
    },
  })

  const events = useScanEvents(scanId, isRunning(scan.data))
  useEffect(() => {
    streamOpen.current = events.connected
  }, [events.connected])

  if (scan.isPending) {
    return <p className="text-muted-foreground">Carregando…</p>
  }
  if (scan.isError) {
    const notFound = scan.error instanceof ApiError && scan.error.status === 404
    return (
      <Problem title={notFound ? 'Scan não encontrado' : 'Não foi possível carregar o scan'}>
        {notFound
          ? 'O endereço pode estar errado, o relatório já expirou (scans anônimos ficam disponíveis por 7 dias) ou ele pertence a outra conta.'
          : errorMessage(scan.error)}
      </Problem>
    )
  }

  const data = scan.data
  if (isRunning(data)) {
    return <ScanProgress scan={data} modules={events.modules} />
  }
  if (data.status === 'FAILED') {
    const reason = Object.values(data.moduleErrors)[0]
    return (
      <Problem title="O scan não pôde ser concluído">
        {reason ?? 'Ocorreu um erro durante a análise.'} Confira se o endereço {data.url} abre no
        navegador e tente de novo.
      </Problem>
    )
  }
  return <ScanReport scan={data} />
}

function Problem({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="mx-auto max-w-2xl space-y-6">
      <Alert variant="destructive">
        <AlertTriangleIcon aria-hidden />
        <AlertTitle>
          <h1>{title}</h1>
        </AlertTitle>
        <AlertDescription>{children}</AlertDescription>
      </Alert>
      <Button asChild variant="outline">
        <Link to="/">Fazer um novo scan</Link>
      </Button>
    </section>
  )
}
