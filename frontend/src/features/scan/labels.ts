import type { FindingResponseSeverity } from '@/api/generated/model'
import type { Messages } from '@/i18n'

export type Severity = FindingResponseSeverity

export const SEVERITY_ORDER: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']

/** Badge colors; text and background keep contrast in light and dark themes. */
export const SEVERITY_CLASS: Record<Severity, string> = {
  CRITICAL: 'bg-red-500/15 text-red-300 ring-1 ring-inset ring-red-400/30',
  HIGH: 'bg-orange-500/15 text-orange-300 ring-1 ring-inset ring-orange-400/30',
  MEDIUM: 'bg-amber-400/15 text-amber-200 ring-1 ring-inset ring-amber-300/30',
  LOW: 'bg-sky-400/10 text-sky-200 ring-1 ring-inset ring-sky-300/25',
  INFO: 'bg-white/[0.06] text-muted-foreground ring-1 ring-inset ring-white/10',
}

export const GRADE_CLASS: Record<string, string> = {
  A: 'bg-emerald-400/10 text-emerald-300 ring-1 ring-inset ring-emerald-300/30',
  B: 'bg-lime-400/10 text-lime-300 ring-1 ring-inset ring-lime-300/30',
  C: 'bg-amber-400/10 text-amber-200 ring-1 ring-inset ring-amber-300/30',
  D: 'bg-orange-500/10 text-orange-300 ring-1 ring-inset ring-orange-400/30',
  F: 'bg-red-500/10 text-red-300 ring-1 ring-inset ring-red-400/30',
}

/** "A02 · Security Misconfiguration" in the current language. */
export function owaspLabel(t: Messages, category: string | undefined): string {
  if (!category) return t.noCategory
  const name = t.owasp[category]
  return name ? `${category.slice(0, 3)} · ${name}` : category
}

export function moduleLabel(t: Messages, module: string): string {
  return t.modules[module] ?? module
}
