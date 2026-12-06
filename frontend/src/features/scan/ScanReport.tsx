import { DownloadIcon, InfoIcon, PartyPopperIcon } from 'lucide-react'
import { Link } from 'react-router'
import { getGetScanReportPdfUrl } from '@/api/generated'
import type { ScanResponse } from '@/api/generated/model'
import { Accordion } from '@/components/ui/accordion'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { cn } from '@/lib/utils'
import { FindingItem } from './FindingItem'
import { GradeHistoryChart } from './GradeHistoryChart'
import { QualityCard } from './QualityCard'
import { ScanComparisonCard } from './ScanComparisonCard'
import { formatDate, formatDateTime } from './format'
import { countBySeverity, groupByOwasp, groupBySeverity, type FindingGroup } from './group'
import {
  GRADE_CLASS,
  MODULE_LABEL,
  SCAN_TYPE_LABEL,
  SEVERITY_CLASS,
  SEVERITY_LABEL,
} from './labels'

export function ScanReport({ scan }: { scan: ScanResponse }) {
  const moduleErrors = Object.entries(scan.moduleErrors)
  const grade = scan.grade ?? '?'
  // Lighthouse scores are shown in their own card, apart from the security findings.
  const quality = scan.findings.find((f) => f.module === 'lighthouse')
  const findings = scan.findings.filter((f) => f.module !== 'lighthouse')

  return (
    <section className="space-y-8">
      <header className="flex flex-col gap-6 rounded-lg border p-6 sm:flex-row sm:items-center">
        <div
          className={cn(
            'flex size-24 shrink-0 items-center justify-center rounded-xl text-5xl font-bold',
            GRADE_CLASS[grade] ?? 'bg-muted',
          )}
          aria-label={`Nota ${grade}`}
        >
          {grade}
        </div>
        <div className="min-w-0 flex-1 space-y-2">
          <h1 className="text-2xl font-semibold break-words">Relatório de {scan.host}</h1>
          <p className="text-sm text-muted-foreground">
            {SCAN_TYPE_LABEL[scan.type] ?? 'Scan'}
            {scan.authenticated ? ' autenticado' : ''} · pontuação {scan.score ?? 0} de 100 ·
            concluído em {formatDateTime(scan.finishedAt)}
          </p>
          <ul className="flex flex-wrap gap-2" aria-label="Achados por severidade">
            {countBySeverity(findings).map(({ severity, count }) => (
              <li
                key={severity}
                className={cn(
                  'rounded-full px-2.5 py-0.5 text-xs font-medium',
                  count ? SEVERITY_CLASS[severity] : 'bg-muted text-muted-foreground/60',
                )}
              >
                {count} {SEVERITY_LABEL[severity].toLowerCase()}
                {count === 1 ? '' : 's'}
              </li>
            ))}
          </ul>
        </div>
        <div className="flex gap-2 self-start sm:flex-col sm:self-center">
          <Button asChild variant="outline">
            {/* Plain link: the browser downloads the file with the session cookie. */}
            <a href={getGetScanReportPdfUrl(scan.id)} download>
              <DownloadIcon aria-hidden />
              Baixar PDF
            </a>
          </Button>
          <Button asChild variant="outline">
            <Link to="/">Novo scan</Link>
          </Button>
        </div>
      </header>

      {/* Both exist only for a logged-in user's scan with an earlier completed scan of the site. */}
      {scan.comparison && (
        <div className="grid gap-4 lg:grid-cols-2">
          <GradeHistoryChart scan={scan} />
          <ScanComparisonCard comparison={scan.comparison} />
        </div>
      )}

      {moduleErrors.length > 0 && (
        <Alert>
          <InfoIcon aria-hidden />
          <AlertTitle>Algumas verificações não puderam ser feitas</AlertTitle>
          <AlertDescription>
            <ul className="list-disc pl-4">
              {moduleErrors.map(([module, message]) => (
                <li key={module}>
                  {MODULE_LABEL[module] ?? module}: {message}
                </li>
              ))}
            </ul>
            <p>A nota considera só as verificações que terminaram.</p>
          </AlertDescription>
        </Alert>
      )}

      {quality && <QualityCard finding={quality} />}

      {findings.length === 0 ? (
        <Alert>
          <PartyPopperIcon aria-hidden />
          <AlertTitle>Nenhum problema encontrado</AlertTitle>
          <AlertDescription>
            As verificações não acharam nada para corrigir neste site.
          </AlertDescription>
        </Alert>
      ) : (
        <Tabs defaultValue="severity" className="gap-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 className="text-xl font-semibold">
              {findings.length} {findings.length === 1 ? 'achado' : 'achados'}
            </h2>
            <TabsList aria-label="Agrupar achados">
              <TabsTrigger value="severity">Por severidade</TabsTrigger>
              <TabsTrigger value="owasp">Por categoria OWASP</TabsTrigger>
            </TabsList>
          </div>
          <TabsContent value="severity">
            <Groups groups={groupBySeverity(findings)} />
          </TabsContent>
          <TabsContent value="owasp">
            <Groups groups={groupByOwasp(findings)} showSeverity />
          </TabsContent>
        </Tabs>
      )}

      <p className="text-xs text-muted-foreground">
        {scan.expiresAt
          ? `Este relatório fica disponível até ${formatDate(scan.expiresAt)}. `
          : 'Este relatório fica salvo no seu histórico. '}
        Categorias segundo o OWASP Top 10:2025.
      </p>
    </section>
  )
}

function Groups({
  groups,
  showSeverity = false,
}: {
  groups: FindingGroup[]
  showSeverity?: boolean
}) {
  return (
    <div className="space-y-6">
      {groups.map((group) => (
        <section key={group.key} aria-labelledby={`group-${group.key}`} className="space-y-2">
          <h3 id={`group-${group.key}`} className="font-medium">
            {group.label}{' '}
            <span className="text-sm font-normal text-muted-foreground">
              ({group.findings.length})
            </span>
          </h3>
          <Accordion type="multiple" className="rounded-lg border px-4">
            {group.findings.map((finding) => (
              <FindingItem key={finding.id} finding={finding} showSeverity={showSeverity} />
            ))}
          </Accordion>
        </section>
      ))}
    </div>
  )
}
