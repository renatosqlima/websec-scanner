import { act, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { TurnstileApi } from '@/features/turnstile/turnstile-script'
import { jsonResponse, renderRoute } from '@/test/render'
import { scan, SCAN_ID } from './fixtures'

type Handler = (init: RequestInit) => Response

/** fetch stub that answers by URL; POST /api/scans uses `onCreate`. */
function stubApi(siteKey: string | null, onCreate: Handler) {
  const fetchMock = vi.fn(async (url: string, init: RequestInit = {}) => {
    if (url === '/api/config') return jsonResponse(200, { turnstileSiteKey: siteKey })
    if (url === '/api/scans' && init.method === 'POST') return onCreate(init)
    if (url === `/api/scans/${SCAN_ID}`) return jsonResponse(200, scan({ status: 'PENDING' }))
    return jsonResponse(404, { status: 404 })
  })
  vi.stubGlobal('fetch', fetchMock)
  return fetchMock
}

const createCalls = (fetchMock: ReturnType<typeof stubApi>) =>
  fetchMock.mock.calls.filter(([url]) => url === '/api/scans')

describe('HomePage', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    delete window.turnstile
  })

  it('creates a passive scan and opens its page', async () => {
    const fetchMock = stubApi(null, () => jsonResponse(202, scan({ status: 'PENDING' })))
    const { router } = renderRoute('/')

    await userEvent.type(screen.getByLabelText('URL da aplicação'), 'exemplo.com')
    await waitFor(() => expect(screen.getByRole('button', { name: 'Analisar' })).toBeEnabled())
    await userEvent.click(screen.getByRole('button', { name: 'Analisar' }))

    await waitFor(() => expect(router.state.location.pathname).toBe(`/scans/${SCAN_ID}`))
    const [, init] = createCalls(fetchMock)[0]
    expect(init?.method).toBe('POST')
    expect(JSON.parse(String(init?.body))).toEqual({ url: 'https://exemplo.com', type: 'PASSIVE' })
    expect(await screen.findByRole('heading', { name: /analisando exemplo.com/i })).toBeVisible()
  })

  it('waits for the Turnstile token, sends it and asks for a new one afterwards', async () => {
    let callback: ((token: string) => void) | undefined
    const turnstile: TurnstileApi = {
      render: vi.fn((_el, options) => {
        callback = options.callback
        return 'widget-1'
      }),
      reset: vi.fn(),
      remove: vi.fn(),
    }
    window.turnstile = turnstile
    const fetchMock = stubApi('site-key', () =>
      jsonResponse(429, { status: 429, detail: 'Você atingiu o limite de scans.' }),
    )
    renderRoute('/')

    await userEvent.type(screen.getByLabelText('URL da aplicação'), 'exemplo.com')
    await waitFor(() => expect(turnstile.render).toHaveBeenCalled())
    expect(vi.mocked(turnstile.render).mock.calls[0][1].sitekey).toBe('site-key')
    expect(screen.getByRole('button', { name: 'Analisar' })).toBeDisabled()

    act(() => callback?.('token-123'))
    await userEvent.click(screen.getByRole('button', { name: 'Analisar' }))

    expect(await screen.findByRole('alert')).toHaveTextContent('limite de scans')
    expect(JSON.parse(String(createCalls(fetchMock)[0][1]?.body)).turnstileToken).toBe('token-123')
    expect(turnstile.reset).toHaveBeenCalledWith('widget-1')
    expect(screen.getByRole('button', { name: 'Analisar' })).toBeDisabled()
  })

  it('validates before calling the API', async () => {
    const fetchMock = stubApi(null, () => jsonResponse(202, scan()))
    renderRoute('/')

    await waitFor(() => expect(screen.getByRole('button', { name: 'Analisar' })).toBeEnabled())
    await userEvent.click(screen.getByRole('button', { name: 'Analisar' }))

    expect(await screen.findByText('Informe a URL.')).toBeVisible()
    expect(createCalls(fetchMock)).toHaveLength(0)
  })

  it('shows why the server refused the target', async () => {
    stubApi(null, () =>
      jsonResponse(422, {
        status: 422,
        title: 'Alvo não permitido',
        detail:
          'O domínio aponta para um endereço interno ou reservado, que não pode ser analisado.',
        reason: 'BLOCKED_ADDRESS',
      }),
    )
    renderRoute('/')

    await userEvent.type(screen.getByLabelText('URL da aplicação'), 'intranet.exemplo.com')
    await waitFor(() => expect(screen.getByRole('button', { name: 'Analisar' })).toBeEnabled())
    await userEvent.click(screen.getByRole('button', { name: 'Analisar' }))

    expect(await screen.findByRole('alert')).toHaveTextContent(/endereço interno ou reservado/)
  })
})
