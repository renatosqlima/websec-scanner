import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { jsonResponse, renderRoute } from '@/test/render'
import { scan, SCAN_ID } from './fixtures'

describe('HomePage', () => {
  afterEach(() => vi.unstubAllGlobals())

  it('creates a passive scan and opens its page', async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse(202, scan({ status: 'PENDING' })))
    vi.stubGlobal('fetch', fetchMock)
    const { router } = renderRoute('/')

    await userEvent.type(screen.getByLabelText('URL da aplicação'), 'exemplo.com')
    await userEvent.click(screen.getByRole('button', { name: 'Analisar' }))

    await waitFor(() => expect(router.state.location.pathname).toBe(`/scans/${SCAN_ID}`))
    const [url, init] = fetchMock.mock.calls[0]
    expect(url).toBe('/api/scans')
    expect(init.method).toBe('POST')
    expect(JSON.parse(init.body)).toEqual({ url: 'https://exemplo.com', type: 'PASSIVE' })
    expect(await screen.findByRole('heading', { name: /analisando exemplo.com/i })).toBeVisible()
  })

  it('validates before calling the API', async () => {
    const fetchMock = vi.fn()
    vi.stubGlobal('fetch', fetchMock)
    renderRoute('/')

    await userEvent.click(screen.getByRole('button', { name: 'Analisar' }))

    expect(await screen.findByText('Informe a URL.')).toBeVisible()
    expect(fetchMock).not.toHaveBeenCalled()
  })

  it('shows why the server refused the target', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        jsonResponse(422, {
          status: 422,
          title: 'Alvo não permitido',
          detail:
            'O domínio aponta para um endereço interno ou reservado, que não pode ser analisado.',
          reason: 'BLOCKED_ADDRESS',
        }),
      ),
    )
    renderRoute('/')

    await userEvent.type(screen.getByLabelText('URL da aplicação'), 'intranet.exemplo.com')
    await userEvent.click(screen.getByRole('button', { name: 'Analisar' }))

    expect(await screen.findByRole('alert')).toHaveTextContent(/endereço interno ou reservado/)
  })
})
