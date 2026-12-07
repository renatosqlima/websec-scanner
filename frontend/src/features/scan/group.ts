import type { FindingResponse } from '@/api/generated/model'
import type { Messages } from '@/i18n'
import { owaspLabel, SEVERITY_ORDER } from './labels'

export interface FindingGroup {
  key: string
  label: string
  findings: FindingResponse[]
}

const bySeverity = (a: FindingResponse, b: FindingResponse) =>
  SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) ||
  a.title.localeCompare(b.title)

export function groupBySeverity(t: Messages, findings: FindingResponse[]): FindingGroup[] {
  return SEVERITY_ORDER.map((severity) => ({
    key: severity,
    label: t.severity[severity],
    findings: findings.filter((f) => f.severity === severity).sort(bySeverity),
  })).filter((g) => g.findings.length > 0)
}

/** OWASP categories in their numeric order (A01..A10), the worst findings first inside each. */
export function groupByOwasp(t: Messages, findings: FindingResponse[]): FindingGroup[] {
  const groups = new Map<string, FindingResponse[]>()
  for (const finding of findings) {
    const key = finding.owaspCategory ?? ''
    groups.set(key, [...(groups.get(key) ?? []), finding])
  }
  return [...groups.entries()]
    .sort(([a], [b]) => (a || 'Z').localeCompare(b || 'Z'))
    .map(([key, items]) => ({
      key: key || 'none',
      label: owaspLabel(t, key || undefined),
      findings: items.sort(bySeverity),
    }))
}

export function countBySeverity(findings: FindingResponse[]) {
  return SEVERITY_ORDER.map((severity) => ({
    severity,
    count: findings.filter((f) => f.severity === severity).length,
  }))
}
