import { useQueryClient } from '@tanstack/react-query'
import { Loader2Icon } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { getListTargetsQueryKey, useCreateTarget, useListTargets } from '@/api/generated'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { errorMessage } from '@/features/scan/errors'
import { TargetCard } from './TargetCard'

export function TargetsPage() {
  const queryClient = useQueryClient()
  const targets = useListTargets()
  const [host, setHost] = useState('')
  const create = useCreateTarget({
    mutation: {
      onSuccess: () => {
        setHost('')
        void queryClient.invalidateQueries({ queryKey: getListTargetsQueryKey() })
      },
    },
  })

  const onSubmit = (e: FormEvent) => {
    e.preventDefault()
    if (host.trim()) create.mutate({ data: { host: host.trim() } })
  }

  return (
    <section className="mx-auto max-w-3xl space-y-8">
      <div className="space-y-2">
        <h1 className="text-2xl font-semibold">Meus sites</h1>
        <p className="text-sm text-muted-foreground">
          Para rodar o scan ativo, prove que o site é seu. A verificação vale só para o host exato:
          <code className="mx-1">www.exemplo.com</code> e <code className="mx-1">exemplo.com</code>
          são sites diferentes.
        </p>
      </div>

      <form onSubmit={onSubmit} className="flex flex-col gap-2 sm:flex-row" noValidate>
        <label htmlFor="host" className="sr-only">
          Domínio do site
        </label>
        <Input
          id="host"
          value={host}
          onChange={(e) => setHost(e.target.value)}
          placeholder="exemplo.com"
          inputMode="url"
          autoComplete="off"
          className="h-10"
        />
        <Button type="submit" className="h-10" disabled={create.isPending || !host.trim()}>
          {create.isPending && <Loader2Icon className="animate-spin" aria-hidden />}
          Adicionar site
        </Button>
      </form>
      {create.isError && (
        <Alert variant="destructive" role="alert">
          <AlertDescription>{errorMessage(create.error)}</AlertDescription>
        </Alert>
      )}

      {targets.isPending ? (
        <p className="text-muted-foreground">Carregando…</p>
      ) : targets.isError ? (
        <Alert variant="destructive">
          <AlertDescription>{errorMessage(targets.error)}</AlertDescription>
        </Alert>
      ) : targets.data.length === 0 ? (
        <p className="text-sm text-muted-foreground">Nenhum site cadastrado ainda.</p>
      ) : (
        <ul className="space-y-4">
          {targets.data.map((t) => (
            <li key={t.id}>
              <TargetCard target={t} />
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}
