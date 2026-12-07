import type { FindingResponse } from '@/api/generated/model'
import { AccordionContent, AccordionItem, AccordionTrigger } from '@/components/ui/accordion'
import { cn } from '@/lib/utils'
import { evidenceSubject } from './evidence'
import { moduleLabel, owaspLabel, SEVERITY_CLASS } from './labels'
import { useT } from '@/i18n'

export function FindingItem({
  finding,
  showSeverity,
}: {
  finding: FindingResponse
  showSeverity: boolean
}) {
  const t = useT()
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
              {t.severity[finding.severity]}
            </span>
          )}
          <span className="font-medium">{finding.title}</span>
          {finding.change === 'NEW' && (
            <span className="rounded-full bg-violet-400/15 px-2 py-0.5 text-xs font-medium text-violet-200 ring-1 ring-violet-300/30 ring-inset">
              {t.finding.new}
            </span>
          )}
          {subject && <code className="text-xs font-normal">{subject}</code>}
          <span className="text-xs font-normal text-muted-foreground">
            {moduleLabel(t, finding.module)}
          </span>
        </span>
      </AccordionTrigger>
      <AccordionContent className="space-y-4 text-sm">
        {finding.description && <p>{finding.description}</p>}
        {finding.impact && (
          <div>
            <h4 className="font-medium">{t.finding.risk}</h4>
            <p className="text-muted-foreground">{finding.impact}</p>
          </div>
        )}
        {remediation.length > 0 && (
          <div className="space-y-2">
            <h4 className="font-medium">{t.finding.howToFix}</h4>
            {remediation.map(([key, value]) => (
              <div key={key}>
                <p className="text-xs font-medium text-muted-foreground">
                  {t.remediation[key] ?? key}
                </p>
                <pre className="mt-1 overflow-x-auto rounded-xl border bg-black/40 px-3.5 py-2.5 font-mono text-xs whitespace-pre-wrap break-words">
                  <code>{value}</code>
                </pre>
              </div>
            ))}
          </div>
        )}
        {evidence && (
          <details>
            <summary className="cursor-pointer text-xs font-medium text-muted-foreground">
              {t.finding.evidence}
            </summary>
            <pre className="mt-1 overflow-x-auto rounded-xl border bg-black/40 px-3.5 py-2.5 font-mono text-xs">
              {JSON.stringify(finding.evidence, null, 2)}
            </pre>
          </details>
        )}
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
          <span>{owaspLabel(t, finding.owaspCategory)}</span>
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
