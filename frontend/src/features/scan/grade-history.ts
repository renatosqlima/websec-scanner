import type { ScanResponse, ScanSummary } from '@/api/generated/model'
import type { Locale } from '@/i18n'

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
export function gradeHistory(
  scans: ScanSummary[],
  current: ScanResponse,
  locale: Locale = 'en',
): GradePoint[] {
  const shortDate = new Intl.DateTimeFormat(locale, { day: '2-digit', month: '2-digit' })
  const dateTime = new Intl.DateTimeFormat(locale, { dateStyle: 'short', timeStyle: 'short' })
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
      when: dateTime.format(new Date(s.finishedAt ?? s.createdAt)),
      score: s.score ?? 0,
      grade: s.grade ?? '?',
    }))
}
