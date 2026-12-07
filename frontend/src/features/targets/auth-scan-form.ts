import { z } from 'zod'
import type { CreateScanRequest } from '@/api/generated/model'
import type { Messages } from '@/i18n'

/** "/conta/pedidos/1" becomes https://<host>/conta/pedidos/1; full URLs stay as they are. */
export function resolveUrl(value: string, host: string): string {
  const trimmed = value.trim()
  return trimmed.startsWith('/') ? `https://${host}${trimmed}` : trimmed
}

function onHost(value: string, host: string): boolean {
  try {
    const url = new URL(value)
    return (url.protocol === 'http:' || url.protocol === 'https:') && url.hostname === host
  } catch {
    return false
  }
}

/**
 * The server checks everything again (same host and port, ACTIVE only, two different accounts);
 * this only catches mistakes before the request.
 */
export function authScanSchema(t: Messages, host: string) {
  const e = t.authScan.errors
  const required = (message: string, max: number) =>
    z.string().trim().min(1, message).max(max, e.tooLong)
  // Passwords are sent as typed (no trim): spaces may be part of them.
  const password = z.string().min(1, e.password).max(1024, e.passwordTooLong)
  const sameHost = e.sameHost(host)
  return z
    .object({
      loginType: z.enum(['JSON', 'FORM']),
      loginUrl: required(e.loginUrl, 2048)
        .transform((v) => resolveUrl(v, host))
        .refine((v) => onHost(v, host), sameHost),
      usernameField: required(e.field, 100),
      passwordField: required(e.field, 100),
      tokenPath: z.string().trim().max(200, e.pathTooLong),
      usernameA: required(e.username, 320),
      passwordA: password,
      usernameB: required(e.username, 320),
      passwordB: password,
      urls: z
        .string()
        .transform((v) =>
          v
            .split('\n')
            .map((line) => line.trim())
            .filter(Boolean)
            .map((line) => resolveUrl(line, host)),
        )
        .refine((list) => list.length > 0, e.pagesMin)
        .refine((list) => list.length <= 20, e.pagesMax)
        .refine((list) => list.every((u) => onHost(u, host)), sameHost),
    })
    .refine((v) => v.usernameA.toLowerCase() !== v.usernameB.toLowerCase(), {
      path: ['usernameB'],
      message: e.sameAccount,
    })
}

export type AuthScanInput = z.input<ReturnType<typeof authScanSchema>>
export type AuthScanValues = z.output<ReturnType<typeof authScanSchema>>

export function toCreateScanRequest(host: string, v: AuthScanValues): CreateScanRequest {
  return {
    url: `https://${host}/`,
    type: 'ACTIVE',
    authentication: {
      loginType: v.loginType,
      loginUrl: v.loginUrl,
      usernameField: v.usernameField,
      passwordField: v.passwordField,
      tokenPath: v.loginType === 'JSON' && v.tokenPath ? v.tokenPath : undefined,
      accountA: { username: v.usernameA, password: v.passwordA },
      accountB: { username: v.usernameB, password: v.passwordB },
      urls: v.urls,
    },
  }
}
