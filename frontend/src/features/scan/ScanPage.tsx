import { useParams } from 'react-router'

// Phase 0 placeholder: progress polling and the report arrive in Phase 1.
export function ScanPage() {
  const { scanId } = useParams()
  return (
    <section className="space-y-2">
      <h1 className="text-2xl font-semibold">Scan</h1>
      <p className="font-mono text-sm text-muted-foreground">{scanId}</p>
    </section>
  )
}
