import { useQueryClient } from '@tanstack/react-query'
import { CheckCircle2Icon, Loader2Icon, RadarIcon, Trash2Icon } from 'lucide-react'
import { useNavigate } from 'react-router'
import {
  getGetScanQueryKey,
  getListTargetsQueryKey,
  useCreateScan,
  useDeleteTarget,
  useVerifyTarget,
} from '@/api/generated'
import type { TargetResponse, VerifyTargetRequestMethod } from '@/api/generated/model'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { errorMessage } from '@/features/scan/errors'
import { useFormat } from '@/features/scan/format'
import { useT } from '@/i18n'
import { AuthenticatedScanForm } from './AuthenticatedScanForm'
import { MonitoringControl } from './MonitoringControl'

export function TargetCard({ target }: { target: TargetResponse }) {
  const t = useT()
  const format = useFormat()
  const queryClient = useQueryClient()
  const refresh = () => queryClient.invalidateQueries({ queryKey: getListTargetsQueryKey() })
  const verify = useVerifyTarget({ mutation: { onSuccess: refresh } })
  const remove = useDeleteTarget({ mutation: { onSuccess: refresh } })
  const navigate = useNavigate()
  const activeScan = useCreateScan({
    mutation: {
      onSuccess: (scan) => {
        queryClient.setQueryData(getGetScanQueryKey(scan.id), scan)
        void navigate(`/scans/${scan.id}`)
      },
      // The worker checks the proof again: a failure may mean the site is no longer verified.
      onError: refresh,
    },
  })

  const runVerify = (method: VerifyTargetRequestMethod) =>
    verify.mutate({ id: target.id, data: { method } })
  const onDelete = () => {
    if (window.confirm(t.targets.remove(target.host))) remove.mutate({ id: target.id })
  }

  return (
    <article className="space-y-4 rounded-3xl border bg-card/50 p-6" aria-label={target.host}>
      <header className="flex flex-wrap items-center justify-between gap-2">
        <div className="space-y-1">
          <h2 className="font-medium break-all">{target.host}</h2>
          {target.verified ? (
            <p className="flex items-center gap-1.5 text-sm text-emerald-300">
              <CheckCircle2Icon className="size-4" aria-hidden />
              {t.targets.verifiedBy(
                t.targets.methods[target.verificationMethod ?? ''] ?? 'DNS',
                format.dateTime(target.verifiedAt),
              )}
            </p>
          ) : (
            <p className="text-sm text-muted-foreground">{t.targets.pending}</p>
          )}
        </div>
        <Button
          variant="ghost"
          size="sm"
          onClick={onDelete}
          disabled={remove.isPending}
          aria-label={t.targets.removeLabel(target.host)}
        >
          <Trash2Icon aria-hidden />
        </Button>
      </header>

      {target.verified && (
        <div className="space-y-2 text-sm">
          <p className="text-muted-foreground">{t.targets.activeText}</p>
          <Button
            size="sm"
            onClick={() =>
              activeScan.mutate({ data: { url: `https://${target.host}/`, type: 'ACTIVE' } })
            }
            disabled={activeScan.isPending}
          >
            {activeScan.isPending ? (
              <Loader2Icon className="animate-spin" aria-hidden />
            ) : (
              <RadarIcon aria-hidden />
            )}
            {t.targets.runActive}
          </Button>
          <AuthenticatedScanForm
            host={target.host}
            pending={activeScan.isPending}
            onSubmit={(data) => activeScan.mutate({ data })}
          />
        </div>
      )}

      {target.verified && <MonitoringControl target={target} />}

      {!target.verified && (
        <Tabs defaultValue="dns" className="gap-3">
          <TabsList aria-label={t.targets.methodLabel}>
            <TabsTrigger value="dns">{t.targets.dnsTab}</TabsTrigger>
            <TabsTrigger value="file">{t.targets.fileTab}</TabsTrigger>
          </TabsList>
          <TabsContent value="dns" className="space-y-3 text-sm">
            <p>{t.targets.dnsText}</p>
            <Field label={t.targets.name} value={target.instructions.dnsName} />
            <Field label={t.targets.value} value={target.instructions.dnsValue} />
            <VerifyButton
              pending={verify.isPending}
              onClick={() => runVerify('DNS_TXT')}
              label={t.targets.verifyDns}
            />
          </TabsContent>
          <TabsContent value="file" className="space-y-3 text-sm">
            <p>{t.targets.fileText}</p>
            <Field label={t.targets.address} value={target.instructions.fileUrl} />
            <Field label={t.targets.content} value={target.instructions.fileContent} />
            <VerifyButton
              pending={verify.isPending}
              onClick={() => runVerify('WELL_KNOWN_FILE')}
              label={t.targets.verifyFile}
            />
          </TabsContent>
        </Tabs>
      )}

      {verify.isError && (
        <Alert variant="destructive" role="alert">
          <AlertDescription>{errorMessage(verify.error)}</AlertDescription>
        </Alert>
      )}
      {activeScan.isError && (
        <Alert variant="destructive" role="alert">
          <AlertDescription>{errorMessage(activeScan.error)}</AlertDescription>
        </Alert>
      )}
      {remove.isError && (
        <Alert variant="destructive" role="alert">
          <AlertDescription>{errorMessage(remove.error)}</AlertDescription>
        </Alert>
      )}
    </article>
  )
}

function Field({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <p className="text-xs font-medium text-muted-foreground">{label}</p>
      <code className="mt-1 block rounded-xl border bg-black/40 px-3.5 py-2.5 font-mono text-xs break-all select-all">
        {value}
      </code>
    </div>
  )
}

function VerifyButton({
  pending,
  onClick,
  label,
}: {
  pending: boolean
  onClick: () => void
  label: string
}) {
  return (
    <Button size="sm" onClick={onClick} disabled={pending}>
      {pending && <Loader2Icon className="animate-spin" aria-hidden />}
      {label}
    </Button>
  )
}
