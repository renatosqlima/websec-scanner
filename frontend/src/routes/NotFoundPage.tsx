import { Link } from 'react-router'
import { Button } from '@/components/ui/button'

export function NotFoundPage() {
  return (
    <section className="flex flex-col items-center gap-6 py-16 text-center">
      <p className="eyebrow">Erro 404</p>
      <h1 className="page-title">Página não encontrada</h1>
      <Button asChild variant="outline">
        <Link to="/">Voltar para o início</Link>
      </Button>
    </section>
  )
}
