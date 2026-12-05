import { render, screen } from '@testing-library/react'
import { createMemoryRouter, RouterProvider } from 'react-router'
import { routes } from './router'

function renderAt(path: string) {
  const router = createMemoryRouter(routes, { initialEntries: [path] })
  render(<RouterProvider router={router} />)
}

describe('routes', () => {
  it('renders the home page', () => {
    renderAt('/')
    expect(screen.getByRole('heading', { name: /teste a segurança/i })).toBeInTheDocument()
    expect(screen.getByLabelText('URL da aplicação')).toBeInTheDocument()
  })

  it('renders the scan page with its id', () => {
    renderAt('/scans/123e4567-e89b-12d3-a456-426614174000')
    expect(screen.getByText('123e4567-e89b-12d3-a456-426614174000')).toBeInTheDocument()
  })

  it('renders not found for unknown routes', () => {
    renderAt('/nao-existe')
    expect(screen.getByRole('heading', { name: /página não encontrada/i })).toBeInTheDocument()
  })
})
