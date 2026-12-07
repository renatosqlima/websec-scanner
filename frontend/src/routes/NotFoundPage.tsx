import { Link } from 'react-router'
import { Button } from '@/components/ui/button'
import { useT } from '@/i18n'

export function NotFoundPage() {
  const t = useT()
  return (
    <section className="flex flex-col items-center gap-6 py-16 text-center">
      <p className="eyebrow">{t.notFound.eyebrow}</p>
      <h1 className="page-title">{t.notFound.title}</h1>
      <Button asChild variant="outline">
        <Link to="/">{t.notFound.back}</Link>
      </Button>
    </section>
  )
}
