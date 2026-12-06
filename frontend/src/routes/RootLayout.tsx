import { Link, NavLink, Outlet } from 'react-router'
import { Button } from '@/components/ui/button'
import { useCurrentUser, useLogout } from '@/features/auth/session'
import { cn } from '@/lib/utils'

export function RootLayout() {
  return (
    <div className="relative flex min-h-svh flex-col overflow-x-clip bg-background text-foreground">
      {/* Faint top light, so the page is not a flat black. */}
      <div
        aria-hidden
        className="pointer-events-none absolute inset-x-0 top-0 h-[520px] bg-[radial-gradient(ellipse_60%_100%_at_50%_0%,rgb(255_255_255/0.07),transparent)]"
      />
      <header className="sticky top-0 z-40 border-b border-white/[0.06] bg-background/70 backdrop-blur-xl">
        <div className="mx-auto flex h-14 max-w-6xl items-center justify-between gap-4 px-5">
          <Link to="/" className="flex items-center gap-2.5 text-[15px] font-medium tracking-tight">
            <LogoMark />
            WebSec Scanner
          </Link>
          <UserNav />
        </div>
      </header>
      <main className="relative mx-auto w-full max-w-6xl flex-1 px-5 py-12 sm:py-16">
        <Outlet />
      </main>
      <footer className="relative border-t border-white/[0.06]">
        <div className="mx-auto flex max-w-6xl flex-col gap-2 px-5 py-8 text-xs text-muted-foreground sm:flex-row sm:items-center sm:justify-between">
          <span>WebSec Scanner · projeto de estudo, gratuito</span>
          <span>Categorias segundo o OWASP Top 10:2025</span>
        </div>
      </footer>
    </div>
  )
}

/** A 3x3 dot grid that fades out: the halftone motif of the home page, in small. */
function LogoMark() {
  const opacity = [1, 0.7, 0.4, 0.7, 0.45, 0.25, 0.4, 0.25, 0.12]
  return (
    <svg viewBox="0 0 18 18" className="size-[18px]" aria-hidden>
      {opacity.map((o, i) => (
        <circle
          key={i}
          cx={3 + (i % 3) * 6}
          cy={3 + Math.floor(i / 3) * 6}
          r="2"
          fill="white"
          opacity={o}
        />
      ))}
    </svg>
  )
}

const navLink = ({ isActive }: { isActive: boolean }) =>
  cn(
    'rounded-full px-3 py-1.5 transition-colors hover:text-foreground',
    isActive ? 'bg-white/[0.08] text-foreground' : 'text-muted-foreground',
  )

function UserNav() {
  const { user, isPending } = useCurrentUser()
  const logout = useLogout()
  if (isPending) return null
  if (!user) {
    return (
      <Button asChild variant="outline" size="sm">
        <Link to="/entrar">Entrar</Link>
      </Button>
    )
  }
  return (
    <nav className="flex items-center gap-1 text-sm" aria-label="Conta">
      <NavLink to="/historico" className={navLink}>
        Histórico
      </NavLink>
      <NavLink to="/sites" className={navLink}>
        Meus sites
      </NavLink>
      <span className="mx-2 hidden max-w-40 truncate text-muted-foreground sm:inline">
        {user.name ?? user.email ?? 'Conta'}
      </span>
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
