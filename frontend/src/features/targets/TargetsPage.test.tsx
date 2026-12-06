import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { TargetResponse } from '@/api/generated/model'
import { jsonResponse, renderRoute } from '@/test/render'

const USER = { id: 'u1', provider: 'GitHub', name: 'Dev' }

function target(overrides: Partial<TargetResponse> = {}): TargetResponse {
  return {
    id: 't1',
    host: 'exemplo.com',
    verified: false,
    createdAt: '2026-12-05T21:00:00Z',
    instructions: {
      dnsName: '_websec-verify.exemplo.com',
      dnsValue: 'websec-verify=tok123',
      fileUrl: 'https://exemplo.com/.well-known/websec-verify.txt',
      fileContent: 'tok123',
    },
    ...overrides,
  }
}

describe('TargetsPage', () => {
  afterEach(() => vi.unstubAllGlobals())

  it('sends anonymous visitors to the login page', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => jsonResponse(200, [])),
    )
    const { router } = renderRoute('/sites')
    await waitFor(() => expect(router.state.location.pathname).toBe('/entrar'))
  })

  it('adds a site and shows how to verify it', async () => {
    let list: TargetResponse[] = []
    const fetchMock = vi.fn(async (url: string, init: RequestInit = {}) => {
      if (url === '/api/targets' && init.method === 'POST') {
        list = [target()]
        return jsonResponse(201, list[0])
      }
      return jsonResponse(200, list)
    })
    vi.stubGlobal('fetch', fetchMock)
    renderRoute('/sites', USER)

    expect(await screen.findByText('Nenhum site cadastrado ainda.')).toBeVisible()
    await userEvent.type(screen.getByLabelText('Domínio do site'), 'exemplo.com')
    await userEvent.click(screen.getByRole('button', { name: 'Adicionar site' }))

    const card = await screen.findByRole('article', { name: 'exemplo.com' })
    expect(within(card).getByText('_websec-verify.exemplo.com')).toBeVisible()
    expect(within(card).getByText('websec-verify=tok123')).toBeVisible()
    expect(
      JSON.parse(String(fetchMock.mock.calls.find(([, i]) => i?.method === 'POST')?.[1]?.body)),
    ).toEqual({ host: 'exemplo.com' })
  })

  it('explains why the verification failed', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) =>
        url.endsWith('/verify')
          ? jsonResponse(422, {
              status: 422,
              detail: 'Não encontramos o registro TXT com o token.',
              reason: 'DNS_RECORD_NOT_FOUND',
            })
          : jsonResponse(200, [target()]),
      ),
    )
    renderRoute('/sites', USER)

    await userEvent.click(await screen.findByRole('button', { name: 'Verificar DNS' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('registro TXT')
  })

  it('shows verified sites without instructions', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () =>
        jsonResponse(200, [
          target({
            verified: true,
            verificationMethod: 'DNS_TXT',
            verifiedAt: '2026-12-05T22:00:00Z',
          }),
        ]),
      ),
    )
    renderRoute('/sites', USER)
    expect(await screen.findByText(/Verificado por registro DNS/)).toBeVisible()
    expect(screen.queryByRole('button', { name: 'Verificar DNS' })).not.toBeInTheDocument()
  })

  it('starts an active scan on a verified site', async () => {
    const fetchMock = vi.fn(async (url: string, init: RequestInit = {}) => {
      if (url === '/api/scans' && init.method === 'POST') {
        return jsonResponse(202, {
          id: 's1',
          url: 'https://exemplo.com/',
          host: 'exemplo.com',
          type: 'ACTIVE',
          status: 'PENDING',
          moduleErrors: {},
          createdAt: '2026-12-05T22:00:00Z',
          findings: [],
        })
      }
      if (url === '/api/scans/s1') {
        return jsonResponse(404, { title: 'Não encontrado' })
      }
      return jsonResponse(200, [
        target({
          verified: true,
          verificationMethod: 'DNS_TXT',
          verifiedAt: '2026-12-05T22:00:00Z',
        }),
      ])
    })
    vi.stubGlobal('fetch', fetchMock)
    const { router } = renderRoute('/sites', USER)

    await userEvent.click(await screen.findByRole('button', { name: 'Rodar scan ativo' }))

    await waitFor(() => expect(router.state.location.pathname).toBe('/scans/s1'))
    const post = fetchMock.mock.calls.find(
      ([url, init]) => url === '/api/scans' && init?.method === 'POST',
    )
    expect(JSON.parse(String(post?.[1]?.body))).toEqual({
      url: 'https://exemplo.com/',
      type: 'ACTIVE',
    })
  })

  it('starts an authenticated active scan with two test accounts', async () => {
    const fetchMock = vi.fn(async (url: string, init: RequestInit = {}) => {
      if (url === '/api/scans' && init.method === 'POST') {
        return jsonResponse(422, {
          title: 'Scan autenticado não permitido',
          detail: 'As contas A e B precisam ser diferentes.',
          reason: 'SAME_ACCOUNT',
        })
      }
      return jsonResponse(200, [
        target({
          verified: true,
          verificationMethod: 'DNS_TXT',
          verifiedAt: '2026-12-05T22:00:00Z',
        }),
      ])
    })
    vi.stubGlobal('fetch', fetchMock)
    renderRoute('/sites', USER)
    const user = userEvent.setup()

    await user.click(await screen.findByText('Scan ativo autenticado (controle de acesso)'))
    expect(screen.getByText(/O ZAP navega e envia ataques logado com a conta A/)).toBeVisible()
    const fill = async (label: string, value: string, index = 0) => {
      const input = screen.getAllByLabelText(label)[index]
      await user.clear(input)
      await user.type(input, value)
    }
    await fill('URL de login', '/rest/user/login')
    await fill('Caminho do token na resposta (opcional)', 'authentication.token')
    await fill('Usuário', 'ana@exemplo.com', 0)
    await fill('Senha', 'senha a', 0)
    await fill('Usuário', 'ana@exemplo.com', 1)
    await fill('Senha', 'senha-b', 1)
    await fill('Páginas da conta A', '/rest/basket/1{enter}https://outro.com/x')
    await user.click(screen.getByRole('button', { name: 'Rodar scan ativo autenticado' }))

    // Checked before any request.
    expect(await screen.findByText('Use uma conta diferente da conta A.')).toBeVisible()
    expect(screen.getByText(/Use uma URL de exemplo.com/)).toBeVisible()
    expect(fetchMock.mock.calls.some(([url]) => url === '/api/scans')).toBe(false)

    await fill('Usuário', 'bia@exemplo.com', 1)
    await fill('Páginas da conta A', '/rest/basket/1')
    await user.click(screen.getByRole('button', { name: 'Rodar scan ativo autenticado' }))

    await waitFor(() =>
      expect(fetchMock.mock.calls.some(([url]) => url === '/api/scans')).toBe(true),
    )
    const post = fetchMock.mock.calls.find(([url]) => url === '/api/scans')
    expect(JSON.parse(String(post?.[1]?.body))).toEqual({
      url: 'https://exemplo.com/',
      type: 'ACTIVE',
      authentication: {
        loginType: 'JSON',
        loginUrl: 'https://exemplo.com/rest/user/login',
        usernameField: 'email',
        passwordField: 'password',
        tokenPath: 'authentication.token',
        accountA: { username: 'ana@exemplo.com', password: 'senha a' },
        accountB: { username: 'bia@exemplo.com', password: 'senha-b' },
        urls: ['https://exemplo.com/rest/basket/1'],
      },
    })
    // The server's answer is shown, and the passwords are cleared from the page.
    expect(await screen.findByText('As contas A e B precisam ser diferentes.')).toBeVisible()
    expect(screen.getAllByLabelText('Senha')[0]).toHaveValue('')
  })

  it('turns weekly monitoring on for a verified site', async () => {
    let list: TargetResponse[] = [
      target({ verified: true, verificationMethod: 'DNS_TXT', verifiedAt: '2026-12-05T21:05:00Z' }),
    ]
    const fetchMock = vi.fn(async (url: string, init: RequestInit = {}) => {
      if (url === '/api/targets/t1/monitoring' && init.method === 'PUT') {
        list = [{ ...list[0], monitorType: 'PASSIVE', nextScanAt: '2026-12-06T04:10:00Z' }]
        return jsonResponse(200, list[0])
      }
      return jsonResponse(200, list)
    })
    vi.stubGlobal('fetch', fetchMock)
    renderRoute('/sites', USER)

    const select = await screen.findByLabelText('Monitoramento semanal')
    expect(select).toHaveValue('')
    await userEvent.selectOptions(select, 'PASSIVE')

    expect(await screen.findByText(/Próximo scan:/)).toBeVisible()
    expect(screen.getByLabelText('Monitoramento semanal')).toHaveValue('PASSIVE')
    const put = fetchMock.mock.calls.find(([, i]) => i?.method === 'PUT')
    expect(JSON.parse(String(put?.[1]?.body))).toEqual({ type: 'PASSIVE' })
  })
})
