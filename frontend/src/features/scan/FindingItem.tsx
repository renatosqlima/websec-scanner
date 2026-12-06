import type { FindingResponse } from '@/api/generated/model'
import { AccordionContent, AccordionItem, AccordionTrigger } from '@/components/ui/accordion'
import { cn } from '@/lib/utils'
import {
  MODULE_LABEL,
  owaspLabel,
  REMEDIATION_LABEL,
  SEVERITY_CLASS,
  SEVERITY_LABEL,
} from './labels'

export function FindingItem({
  finding,
  showSeverity,
}: {
  finding: FindingResponse
  showSeverity: boolean
}) {
  const remediation = Object.entries(finding.remediation)
  const evidence = Object.keys(finding.evidence).length > 0
  const subject = evidenceSubject(finding.evidence)

  return (
    <AccordionItem value={finding.id}>
      <AccordionTrigger className="items-center hover:no-underline">
        <span className="flex flex-1 flex-wrap items-center gap-x-3 gap-y-1">
          {showSeverity && (
            <span
              className={cn(
                'rounded-full px-2 py-0.5 text-xs font-medium',
                SEVERITY_CLASS[finding.severity],
              )}
            >
              {SEVERITY_LABEL[finding.severity]}
            </span>
          )}
          <span className="font-medium">{finding.title}</span>
          {subject && <code className="text-xs font-normal">{subject}</code>}
          <span className="text-xs font-normal text-muted-foreground">
            {MODULE_LABEL[finding.module] ?? finding.module}
          </span>
        </span>
      </AccordionTrigger>
      <AccordionContent className="space-y-4 text-sm">
        {finding.description && <p>{finding.description}</p>}
        {finding.impact && (
          <div>
            <h4 className="font-medium">Risco</h4>
            <p className="text-muted-foreground">{finding.impact}</p>
          </div>
        )}
        {remediation.length > 0 && (
          <div className="space-y-2">
            <h4 className="font-medium">Como corrigir</h4>
            {remediation.map(([key, value]) => (
              <div key={key}>
                <p className="text-xs font-medium text-muted-foreground">
                  {REMEDIATION_LABEL[key] ?? key}
                </p>
                <pre className="mt-1 overflow-x-auto rounded-md bg-muted px-3 py-2 text-xs whitespace-pre-wrap break-words">
                  <code>{value}</code>
                </pre>
              </div>
            ))}
          </div>
        )}
        {evidence && (
          <details>
            <summary className="cursor-pointer text-xs font-medium text-muted-foreground">
              Evidência
            </summary>
            <pre className="mt-1 overflow-x-auto rounded-md bg-muted px-3 py-2 text-xs">
              {JSON.stringify(finding.evidence, null, 2)}
            </pre>
          </details>
        )}
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
          <span>{owaspLabel(finding.owaspCategory)}</span>
          <code>{finding.checkId}</code>
          {finding.references.map((ref) => (
            <a
              key={ref}
              href={ref}
              target="_blank"
              rel="noopener noreferrer"
              className="underline underline-offset-2 hover:text-foreground"
            >
              {new URL(ref).hostname}
            </a>
          ))}
        </div>
      </AccordionContent>
    </AccordionItem>
  )
}

/** Which occurrence this is, when a check can repeat (e.g. one finding per JS library). */
function evidenceSubject(evidence: Record<string, unknown>): string | null {
  if (typeof evidence.library === 'string') {
    const versions = Array.isArray(evidence.versions) ? evidence.versions.join(', ') : ''
    return versions ? `${evidence.library} ${versions}` : evidence.library
  }
  // Nuclei templates and ZAP rules: the name of the test that matched.
  if (typeof evidence.name === 'string') return evidence.name
  return null
}
