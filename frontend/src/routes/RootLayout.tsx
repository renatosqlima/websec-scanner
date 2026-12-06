import { Link, Outlet } from 'react-router'
import { Button } from '@/components/ui/button'
import { useCurrentUser, useLogout } from '@/features/auth/session'

export function RootLayout() {
  return (
    <div className="flex min-h-svh flex-col bg-background text-foreground">
      <header className="border-b">
        <div className="mx-auto flex h-14 max-w-5xl items-center justify-between gap-4 px-4">
          <Link to="/" className="font-semibold">
            WebSec Scanner
          </Link>
          <UserNav />
        </div>
      </header>
      <main className="mx-auto w-full max-w-5xl flex-1 px-4 py-10">
        <Outlet />
      </main>
    </div>
  )
}

function UserNav() {
  const { user, isPending } = useCurrentUser()
  const logout = useLogout()
  if (isPending) return null
  if (!user) {
    return (
      <Button asChild variant="ghost" size="sm">
        <Link to="/entrar">Entrar</Link>
      </Button>
    )
  }
  return (
    <nav className="flex items-center gap-3 text-sm" aria-label="Conta">
      <Link to="/historico" className="hover:underline">
        Histórico
      </Link>
      <Link to="/sites" className="hover:underline">
        Meus sites
      </Link>
      <span className="text-muted-foreground">{user.name ?? user.email ?? 'Conta'}</span>
      <Button
        variant="outline"
        size="sm"
        onClick={() => logout.mutate()}
        disabled={logout.isPending}
      >
        Sair
      </Button>
    </nav>
  )
}
