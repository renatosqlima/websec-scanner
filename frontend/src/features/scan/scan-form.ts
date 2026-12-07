import { z } from 'zod'
import type { Messages } from '@/i18n'

/** Adds https:// when the user types only the domain ("exemplo.com"). */
export function normalizeUrl(value: string): string {
  const trimmed = value.trim()
  return /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`
}

function isHttpUrl(value: string): boolean {
  try {
    const url = new URL(value)
    return (url.protocol === 'http:' || url.protocol === 'https:') && url.hostname.includes('.')
  } catch {
    return false
  }
}

// The server (TargetGuard) is the real check; this only catches typos before the request.
export function scanFormSchema(t: Messages) {
  return z.object({
    url: z
      .string()
      .trim()
      .min(1, t.scanForm.urlRequired)
      .max(2048, t.scanForm.urlTooLong)
      .transform(normalizeUrl)
      .refine(isHttpUrl, t.scanForm.urlInvalid),
  })
}

export type ScanFormInput = z.input<ReturnType<typeof scanFormSchema>>
export type ScanFormValues = z.output<ReturnType<typeof scanFormSchema>>
