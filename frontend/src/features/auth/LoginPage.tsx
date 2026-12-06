import { LogInIcon } from 'lucide-react'
import { Navigate, useSearchParams } from 'react-router'
import { useGetLoginProviders } from '@/api/generated'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { useCurrentUser } from './session'

export function LoginPage() {
  const [params] = useSearchParams()
  const { user } = useCurrentUser()
  const providers = useGetLoginProviders({ query: { staleTime: Infinity } })

  if (user) return <Navigate to="/" replace />

  return (
    <section className="mx-auto max-w-sm space-y-6 pt-6">
      <div className="space-y-2">
        <h1 className="text-2xl font-semibold">Entrar</h1>
        <p className="text-sm text-muted-foreground">
          Com uma conta você guarda o histórico dos scans e, depois de verificar seu domínio, pode
          rodar o scan ativo.
        </p>
      </div>

      {params.get('erro') && (
        <Alert variant="destructive" role="alert">
          <AlertDescription>Não foi possível concluir o login. Tente de novo.</AlertDescription>
        </Alert>
      )}

      {providers.isPending ? (
        <p className="text-sm text-muted-foreground">Carregando…</p>
      ) : providers.data?.length ? (
        <div className="space-y-2">
          {providers.data.map((p) => (
            <Button key={p.id} asChild variant="outline" className="h-11 w-full">
              {/* Full navigation: the OAuth2 flow redirects to the provider. */}
              <a href={p.loginUrl}>
                <LogInIcon aria-hidden />
                Entrar com {p.name}
              </a>
            </Button>
          ))}
        </div>
      ) : (
        <Alert>
          <AlertDescription>
            O login ainda não foi configurado neste servidor. Você pode continuar usando o scan
            passivo sem conta.
          </AlertDescription>
        </Alert>
      )}
    </section>
  )
}
