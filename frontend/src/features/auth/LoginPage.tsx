import { LogInIcon } from 'lucide-react'
import { Navigate, useSearchParams } from 'react-router'
import { useGetLoginProviders } from '@/api/generated'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { useT } from '@/i18n'
import { useCurrentUser } from './session'

export function LoginPage() {
  const t = useT()
  const [params] = useSearchParams()
  const { user } = useCurrentUser()
  const providers = useGetLoginProviders({ query: { staleTime: Infinity } })

  if (user) return <Navigate to="/" replace />

  return (
    <section className="glass mx-auto max-w-md space-y-7 rounded-3xl p-8 text-center sm:p-10">
      <div className="space-y-3">
        <h1 className="page-title">{t.login.title}</h1>
        <p className="text-sm text-muted-foreground">{t.login.text}</p>
      </div>

      {params.get('erro') && (
        <Alert variant="destructive" role="alert">
          <AlertDescription>{t.login.failed}</AlertDescription>
        </Alert>
      )}

      {providers.isPending ? (
        <p className="text-sm text-muted-foreground">{t.common.loading}</p>
      ) : providers.data?.length ? (
        <div className="space-y-2">
          {providers.data.map((p) => (
            <Button key={p.id} asChild variant="outline" className="h-12 w-full">
              {/* Full navigation: the OAuth2 flow redirects to the provider. */}
              <a href={p.loginUrl}>
                <LogInIcon aria-hidden />
                {t.login.with(p.name)}
              </a>
            </Button>
          ))}
        </div>
      ) : (
        <Alert>
          <AlertDescription>{t.login.notConfigured}</AlertDescription>
        </Alert>
      )}
    </section>
  )
}
