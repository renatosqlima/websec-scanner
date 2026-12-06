import { useQueryClient } from '@tanstack/react-query'
import { CalendarClockIcon } from 'lucide-react'
import { getListTargetsQueryKey, useSetTargetMonitoring } from '@/api/generated'
import type { MonitoringRequestType, TargetResponse } from '@/api/generated/model'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { errorMessage } from '@/features/scan/errors'
import { formatDateTime } from '@/features/scan/format'

const OPTIONS: { value: '' | MonitoringRequestType; label: string }[] = [
  { value: '', label: 'Desligado' },
  { value: 'PASSIVE', label: 'Scan passivo toda semana' },
  { value: 'ACTIVE', label: 'Scan ativo toda semana' },
]

/** Weekly monitoring of a verified site: off, passive or active. */
export function MonitoringControl({ target }: { target: TargetResponse }) {
  const queryClient = useQueryClient()
  const update = useSetTargetMonitoring({
    mutation: {
      onSuccess: () => queryClient.invalidateQueries({ queryKey: getListTargetsQueryKey() }),
    },
  })
  const selectId = `monitoring-${target.id}`

  return (
    <div className="space-y-2 text-sm">
      <label htmlFor={selectId} className="flex items-center gap-1.5 font-medium">
        <CalendarClockIcon className="size-4" aria-hidden />
        Monitoramento semanal
      </label>
      <select
        id={selectId}
        className="h-9 w-full max-w-xs rounded-xl border bg-white/[0.03] px-3 text-sm disabled:opacity-50"
        value={target.monitorType ?? ''}
        disabled={update.isPending}
        onChange={(event) =>
          update.mutate({
            id: target.id,
            // No type turns monitoring off.
            data: { type: (event.target.value || undefined) as MonitoringRequestType | undefined },
          })
        }
      >
        {OPTIONS.map((option) => (
          <option key={option.value} value={option.value}>
            {option.label}
          </option>
        ))}
      </select>
      {target.monitorType && target.nextScanAt && (
        <p className="text-muted-foreground">
          Próximo scan: {formatDateTime(target.nextScanAt)}. Os resultados ficam no histórico,
          comparados com o scan anterior.
        </p>
      )}
      {update.isError && (
        <Alert variant="destructive" role="alert">
          <AlertDescription>{errorMessage(update.error)}</AlertDescription>
        </Alert>
      )}
    </div>
  )
}
