import { useLocale, type Locale } from '@/i18n'

function formatters(locale: Locale) {
  return {
    dateTime: new Intl.DateTimeFormat(locale, { dateStyle: 'short', timeStyle: 'short' }),
    date: new Intl.DateTimeFormat(locale, { dateStyle: 'long' }),
  }
}

const cache = new Map<Locale, ReturnType<typeof formatters>>()

function get(locale: Locale) {
  let f = cache.get(locale)
  if (!f) {
    f = formatters(locale)
    cache.set(locale, f)
  }
  return f
}

/** Date formatting in the current language. */
export function useFormat() {
  const locale = useLocale()
  const f = get(locale)
  return {
    dateTime: (iso: string | undefined | null) => (iso ? f.dateTime.format(new Date(iso)) : ''),
    date: (iso: string | undefined | null) => (iso ? f.date.format(new Date(iso)) : ''),
  }
}
