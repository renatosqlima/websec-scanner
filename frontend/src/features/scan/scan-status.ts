import type { ScanResponse } from '@/api/generated/model'

export const POLL_INTERVAL_MS = 2500

/** With the event stream open, polling only covers a missed event. */
export const STREAM_FALLBACK_POLL_MS = 15_000

export function isRunning(scan: ScanResponse | undefined): boolean {
  return scan?.status === 'PENDING' || scan?.status === 'RUNNING'
}
