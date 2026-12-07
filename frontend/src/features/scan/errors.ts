import { currentMessages } from '@/i18n'
import { ApiError } from '@/lib/api-fetch'

/** Message in the current language for any error thrown by the API client (the API answers in it). */
export function errorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    const fieldErrors = error.problem?.errors as Record<string, string> | undefined
    const first = fieldErrors && Object.values(fieldErrors)[0]
    return first ?? error.problem?.detail ?? currentMessages().common.requestFailed
  }
  return currentMessages().common.networkError
}
