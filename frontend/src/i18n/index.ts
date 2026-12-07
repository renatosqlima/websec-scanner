import { en, type Messages } from './en'
import { getLocale, useLocale, type Locale } from './locale'
import { ptBR } from './pt-BR'

export { LOCALES, getLocale, setLocale, useLocale, type Locale } from './locale'
export type { Messages } from './en'

const MESSAGES: Record<Locale, Messages> = { en, 'pt-BR': ptBR }

export function messagesFor(locale: Locale): Messages {
  return MESSAGES[locale]
}

/** Texts of the current language; re-renders the component when the language changes. */
export function useT(): Messages {
  return MESSAGES[useLocale()]
}

/** Texts of the current language outside React (validation schemas, helpers). */
export function currentMessages(): Messages {
  return MESSAGES[getLocale()]
}
