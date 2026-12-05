import { screen } from '@testing-library/react'
import { renderRoute } from '@/test/render'

describe('routes', () => {
  it('renders the home page', () => {
    renderRoute('/')
    expect(screen.getByRole('heading', { name: /teste a segurança/i })).toBeInTheDocument()
    expect(screen.getByLabelText('URL da aplicação')).toBeInTheDocument()
  })

  it('renders not found for unknown routes', () => {
    renderRoute('/nao-existe')
    expect(screen.getByRole('heading', { name: /página não encontrada/i })).toBeInTheDocument()
  })
})
