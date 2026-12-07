import { useSyncExternalStore } from 'react'

/** The two languages of the interface. English is the default; the choice is kept in the browser. */
export const LOCALES = ['en', 'pt-BR'] as const
export type Locale = (typeof LOCALES)[number]

const STORAGE_KEY = 'websec-locale'
const listeners = new Set<() => void>()

function stored(): Locale {
  try {
    const value = localStorage.getItem(STORAGE_KEY)
    return (LOCALES as readonly string[]).includes(value ?? '') ? (value as Locale) : 'en'
  } catch {
    return 'en'
  }
}

let current: Locale = stored()
if (typeof document !== 'undefined') document.documentElement.lang = current

/** Current language, for code outside React (the API client sends it as Accept-Language). */
export function getLocale(): Locale {
  return current
}

export function setLocale(locale: Locale) {
  if (locale === current) return
  current = locale
  try {
    localStorage.setItem(STORAGE_KEY, locale)
  } catch {
    // Private mode: the choice lasts until the page is closed.
  }
  document.documentElement.lang = locale
  listeners.forEach((listener) => listener())
}

function subscribe(listener: () => void) {
  listeners.add(listener)
  return () => listeners.delete(listener)
}

export function useLocale(): Locale {
  return useSyncExternalStore(subscribe, getLocale, getLocale)
}
