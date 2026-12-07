import { useEffect, useRef, useState } from 'react'
import { loadTurnstile, type TurnstileApi } from './turnstile-script'
import { getLocale, useT } from '@/i18n'

interface Props {
  siteKey: string
  /** Receives the token, or null when it expires or fails. */
  onToken: (token: string | null) => void
  /** Change it to get a fresh token (tokens are single use). */
  resetKey: number
}

export function TurnstileWidget({ siteKey, onToken, resetKey }: Props) {
  const t = useT()
  const container = useRef<HTMLDivElement>(null)
  const api = useRef<{ turnstile: TurnstileApi; id: string } | null>(null)
  const onTokenRef = useRef(onToken)
  const [failed, setFailed] = useState(false)

  useEffect(() => {
    onTokenRef.current = onToken
  }, [onToken])

  useEffect(() => {
    let cancelled = false
    loadTurnstile()
      .then((turnstile) => {
        if (cancelled || !container.current) return
        const id = turnstile.render(container.current, {
          sitekey: siteKey,
          action: 'scan',
          language: getLocale() === 'pt-BR' ? 'pt-br' : 'en',
          theme: 'dark',
          // The check runs in the background; a challenge only shows if Cloudflare asks for one.
          appearance: 'interaction-only',
          callback: (token) => onTokenRef.current(token),
          'expired-callback': () => onTokenRef.current(null),
          'error-callback': () => onTokenRef.current(null),
        })
        api.current = { turnstile, id }
      })
      .catch(() => !cancelled && setFailed(true))
    return () => {
      cancelled = true
      if (api.current) api.current.turnstile.remove(api.current.id)
      api.current = null
    }
  }, [siteKey])

  useEffect(() => {
    if (resetKey > 0 && api.current) {
      onTokenRef.current(null)
      api.current.turnstile.reset(api.current.id)
    }
  }, [resetKey])

  if (failed) {
    return (
      <p className="text-sm text-destructive" role="alert">
        {t.home.robotCheckFailed}
      </p>
    )
  }
  return <div ref={container} data-testid="turnstile" />
}
