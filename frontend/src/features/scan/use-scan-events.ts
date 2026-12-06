import { useQueryClient } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { getGetScanQueryKey } from '@/api/generated'
import type { ScanResponse } from '@/api/generated/model'

export type ModuleState = 'PENDING' | 'RUNNING' | 'DONE' | 'FAILED'

export interface ModuleProgress {
  id: string
  state: ModuleState
}

/** Body of a `progress` event of GET /api/scans/{id}/events (left out of the OpenAPI contract). */
interface ProgressEvent {
  status: ScanResponse['status']
  modules: ModuleProgress[]
}

/**
 * Follows a running scan over server-sent events. The generated client cannot read a stream, so
 * this is the one place that talks to the API without it. When the status changes, the scan query
 * is refetched; `connected` lets the page slow its polling down to a safety net.
 */
export function useScanEvents(scanId: string, enabled: boolean) {
  const queryClient = useQueryClient()
  const [modules, setModules] = useState<ModuleProgress[]>([])
  const [connected, setConnected] = useState(false)

  useEffect(() => {
    if (!enabled || typeof EventSource === 'undefined') return
    const source = new EventSource(`/api/scans/${encodeURIComponent(scanId)}/events`)
    let status: string | undefined
    source.onopen = () => setConnected(true)
    source.onerror = () => setConnected(false) // EventSource reconnects by itself
    source.addEventListener('progress', (event) => {
      const data = JSON.parse((event as MessageEvent<string>).data) as ProgressEvent
      if (data.modules.length > 0) setModules(data.modules)
      if (data.status !== status) {
        status = data.status
        void queryClient.invalidateQueries({ queryKey: getGetScanQueryKey(scanId) })
      }
      if (data.status === 'COMPLETED' || data.status === 'FAILED') source.close()
    })
    return () => {
      source.close()
      setConnected(false)
    }
  }, [scanId, enabled, queryClient])

  return { modules, connected }
}
