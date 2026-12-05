import type { ScanResponse } from '@/api/generated/model'

export const POLL_INTERVAL_MS = 2500

export function isRunning(scan: ScanResponse | undefined): boolean {
  return scan?.status === 'PENDING' || scan?.status === 'RUNNING'
}
