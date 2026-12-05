import { ApiError } from '@/lib/api-fetch'

/** Message in pt-BR for any error thrown by the API client. */
export function errorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    const fieldErrors = error.problem?.errors as Record<string, string> | undefined
    const first = fieldErrors && Object.values(fieldErrors)[0]
    return first ?? error.problem?.detail ?? 'Não foi possível concluir a solicitação.'
  }
  return 'Não foi possível falar com o servidor. Verifique sua conexão e tente novamente.'
}
