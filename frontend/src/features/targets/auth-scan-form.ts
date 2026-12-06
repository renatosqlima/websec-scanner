import { z } from 'zod'
import type { CreateScanRequest } from '@/api/generated/model'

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

const required = (message: string, max: number) =>
  z.string().trim().min(1, message).max(max, 'Valor longo demais.')

// Passwords are sent as typed (no trim): spaces may be part of them.
const password = z.string().min(1, 'Informe a senha.').max(1024, 'Senha longa demais.')

/**
 * The server checks everything again (same host and port, ACTIVE only, two different accounts);
 * this only catches mistakes before the request.
 */
export function authScanSchema(host: string) {
  const sameHost = `Use uma URL de ${host} ou um caminho começando com /.`
  return z
    .object({
      loginType: z.enum(['JSON', 'FORM']),
      loginUrl: required('Informe a URL de login.', 2048)
        .transform((v) => resolveUrl(v, host))
        .refine((v) => onHost(v, host), sameHost),
      usernameField: required('Informe o nome do campo.', 100),
      passwordField: required('Informe o nome do campo.', 100),
      tokenPath: z.string().trim().max(200, 'Caminho longo demais.'),
      usernameA: required('Informe o usuário.', 320),
      passwordA: password,
      usernameB: required('Informe o usuário.', 320),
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
        .refine((list) => list.length > 0, 'Informe ao menos uma página da conta A.')
        .refine((list) => list.length <= 20, 'Informe no máximo 20 páginas.')
        .refine((list) => list.every((u) => onHost(u, host)), sameHost),
    })
    .refine((v) => v.usernameA.toLowerCase() !== v.usernameB.toLowerCase(), {
      path: ['usernameB'],
      message: 'Use uma conta diferente da conta A.',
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
