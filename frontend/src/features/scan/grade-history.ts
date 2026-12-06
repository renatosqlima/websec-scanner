import type { ScanResponse, ScanSummary } from '@/api/generated/model'
import { formatDateTime } from './format'

const shortDate = new Intl.DateTimeFormat('pt-BR', { day: '2-digit', month: '2-digit' })

export interface GradePoint {
  id: string
  label: string
  when: string
  score: number
  grade: string
}

/**
 * The user's completed scans of the same site and type, oldest first, up to the scan on screen.
 * Passive and active scans run different checks, so their grades are not mixed in one line.
 */
export function gradeHistory(scans: ScanSummary[], current: ScanResponse): GradePoint[] {
  return scans
    .filter(
      (s) =>
        s.host === current.host &&
        s.type === current.type &&
        s.status === 'COMPLETED' &&
        s.score != null &&
        s.createdAt <= current.createdAt,
    )
    .sort((a, b) => a.createdAt.localeCompare(b.createdAt))
    .map((s) => ({
      id: s.id,
      label: shortDate.format(new Date(s.finishedAt ?? s.createdAt)),
      when: formatDateTime(s.finishedAt ?? s.createdAt),
      score: s.score ?? 0,
      grade: s.grade ?? '?',
    }))
}
