import { getLocale } from '@/i18n/locale'

/**
 * Fetch used by the orval-generated client. Same-origin requests only (the API is behind /api),
 * cookies included, and any non-2xx answer becomes an ApiError carrying the RFC 9457 body.
 */
export interface ProblemDetail {
  type?: string
  title?: string
  status?: number
  detail?: string
  instance?: string
  [key: string]: unknown
}

export class ApiError extends Error {
  readonly status: number
  readonly problem: ProblemDetail | null

  constructor(status: number, problem: ProblemDetail | null) {
    super(problem?.detail ?? `HTTP ${status}`)
    this.name = 'ApiError'
    this.status = status
    this.problem = problem
  }
}

/** Error type of the generated hooks: an ApiError whose body has the documented schema. */
export type ErrorType<E> = ApiError & { problem: E | null }

function readCookie(name: string): string | undefined {
  return document.cookie
    .split('; ')
    .find((c) => c.startsWith(`${name}=`))
    ?.slice(name.length + 1)
}

export async function apiFetch<T>(url: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers)
  headers.set('Accept', 'application/json, application/problem+json')
  // Texts of findings and errors come back in the interface language.
  headers.set('Accept-Language', getLocale())
  // CSRF (Spring CookieCsrfTokenRepository); harmless before login exists.
  const xsrf = readCookie('XSRF-TOKEN')
  if (xsrf && options.method && options.method !== 'GET') {
    headers.set('X-XSRF-TOKEN', decodeURIComponent(xsrf))
  }
  const response = await fetch(url, { ...options, headers, credentials: 'same-origin' })
  const text = await response.text()
  const body: unknown = text ? JSON.parse(text) : null
  if (!response.ok) {
    throw new ApiError(response.status, (body as ProblemDetail | null) ?? null)
  }
  return body as T
}

export default apiFetch
