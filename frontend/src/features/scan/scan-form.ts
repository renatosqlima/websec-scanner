import { z } from 'zod'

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
export const scanFormSchema = z.object({
  url: z
    .string()
    .trim()
    .min(1, 'Informe a URL.')
    .max(2048, 'A URL é longa demais.')
    .transform(normalizeUrl)
    .refine(isHttpUrl, 'Informe uma URL válida, como https://exemplo.com.'),
})

export type ScanFormInput = z.input<typeof scanFormSchema>
export type ScanFormValues = z.output<typeof scanFormSchema>
