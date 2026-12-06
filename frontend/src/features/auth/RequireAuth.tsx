import type { ReactNode } from 'react'
import { Navigate } from 'react-router'
import { useCurrentUser } from './session'

/** Sends anonymous visitors to the login page. The API enforces it too (401). */
export function RequireAuth({ children }: { children: ReactNode }) {
  const { user, isPending } = useCurrentUser()
  if (isPending) return <p className="text-muted-foreground">Carregando…</p>
  if (!user) return <Navigate to="/entrar" replace />
  return children
}
