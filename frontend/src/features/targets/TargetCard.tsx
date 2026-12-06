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
import { formatDateTime } from '@/features/scan/format'
import { AuthenticatedScanForm } from './AuthenticatedScanForm'
import { MonitoringControl } from './MonitoringControl'

const METHOD_LABEL: Record<string, string> = {
  DNS_TXT: 'registro DNS',
  WELL_KNOWN_FILE: 'arquivo .well-known',
}

export function TargetCard({ target }: { target: TargetResponse }) {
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
    if (window.confirm(`Remover ${target.host}?`)) remove.mutate({ id: target.id })
  }

  return (
    <article className="space-y-4 rounded-3xl border bg-card/50 p-6" aria-label={target.host}>
      <header className="flex flex-wrap items-center justify-between gap-2">
        <div className="space-y-1">
          <h2 className="font-medium break-all">{target.host}</h2>
          {target.verified ? (
            <p className="flex items-center gap-1.5 text-sm text-emerald-300">
              <CheckCircle2Icon className="size-4" aria-hidden />
              Verificado por {METHOD_LABEL[target.verificationMethod ?? ''] ?? 'DNS'} em{' '}
              {formatDateTime(target.verifiedAt)}
            </p>
          ) : (
            <p className="text-sm text-muted-foreground">Aguardando verificação</p>
          )}
        </div>
        <Button
          variant="ghost"
          size="sm"
          onClick={onDelete}
          disabled={remove.isPending}
          aria-label={`Remover ${target.host}`}
        >
          <Trash2Icon aria-hidden />
        </Button>
      </header>

      {target.verified && (
        <div className="space-y-2 text-sm">
          <p className="text-muted-foreground">
            O scan ativo procura falhas de aplicação (injeção, XSS, arquivos expostos, bibliotecas
            com falhas conhecidas). Ele envia requisições de teste ao site e pode levar até 30
            minutos. A verificação do domínio é checada de novo antes de começar.
          </p>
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
            Rodar scan ativo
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
          <TabsList aria-label="Método de verificação">
            <TabsTrigger value="dns">Registro DNS</TabsTrigger>
            <TabsTrigger value="file">Arquivo</TabsTrigger>
          </TabsList>
          <TabsContent value="dns" className="space-y-3 text-sm">
            <p>Crie um registro TXT no DNS do domínio:</p>
            <Field label="Nome" value={target.instructions.dnsName} />
            <Field label="Valor" value={target.instructions.dnsValue} />
            <VerifyButton
              pending={verify.isPending}
              onClick={() => runVerify('DNS_TXT')}
              label="Verificar DNS"
            />
          </TabsContent>
          <TabsContent value="file" className="space-y-3 text-sm">
            <p>Publique um arquivo de texto, acessível por HTTPS, com este conteúdo:</p>
            <Field label="Endereço" value={target.instructions.fileUrl} />
            <Field label="Conteúdo" value={target.instructions.fileContent} />
            <VerifyButton
              pending={verify.isPending}
              onClick={() => runVerify('WELL_KNOWN_FILE')}
              label="Verificar arquivo"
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
