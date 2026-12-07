import { useQueryClient } from '@tanstack/react-query'
import { cn } from '@/lib/utils'
import { LOCALES, setLocale, useLocale, useT, type Locale } from '.'

const SHORT: Record<Locale, string> = { en: 'EN', 'pt-BR': 'PT' }
const NAME: Record<Locale, string> = { en: 'English', 'pt-BR': 'Português' }

/** EN | PT toggle. The API answers in the chosen language, so cached answers are fetched again. */
export function LanguageSwitcher() {
  const locale = useLocale()
  const t = useT()
  const queryClient = useQueryClient()

  const choose = (next: Locale) => {
    if (next === locale) return
    setLocale(next)
    void queryClient.invalidateQueries()
  }

  return (
    <div
      role="group"
      aria-label={t.common.language}
      className="flex rounded-full border border-white/10 bg-white/[0.04] p-0.5 font-mono text-[11px]"
    >
      {LOCALES.map((l) => (
        <button
          key={l}
          type="button"
          lang={l}
          title={NAME[l]}
          aria-label={NAME[l]}
          aria-pressed={l === locale}
          onClick={() => choose(l)}
          className={cn(
            'rounded-full px-2.5 py-1 tracking-wider transition-colors',
            l === locale ? 'bg-white text-black' : 'text-muted-foreground hover:text-foreground',
          )}
        >
          {SHORT[l]}
        </button>
      ))}
    </div>
  )
}
