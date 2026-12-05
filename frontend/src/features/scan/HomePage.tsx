import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'

// Phase 0 placeholder: the form is wired to POST /api/scans in Phase 1.
export function HomePage() {
  return (
    <section className="space-y-6">
      <div className="space-y-2">
        <h1 className="text-3xl font-bold tracking-tight">Teste a segurança do seu site</h1>
        <p className="text-muted-foreground">
          Informe a URL da aplicação e receba um relatório com o que precisa ser corrigido.
        </p>
      </div>
      <form className="flex gap-2" onSubmit={(e) => e.preventDefault()}>
        <Input
          type="url"
          name="url"
          placeholder="https://exemplo.com"
          aria-label="URL da aplicação"
          disabled
        />
        <Button type="submit" disabled>
          Analisar
        </Button>
      </form>
    </section>
  )
}
