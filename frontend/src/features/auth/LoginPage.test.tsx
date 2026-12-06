import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { jsonResponse, renderRoute } from '@/test/render'

describe('LoginPage', () => {
  afterEach(() => vi.unstubAllGlobals())

  it('lists the configured providers as plain links to the OAuth2 flow', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () =>
        jsonResponse(200, [
          { id: 'github', name: 'GitHub', loginUrl: '/oauth2/authorization/github' },
          { id: 'google', name: 'Google', loginUrl: '/oauth2/authorization/google' },
        ]),
      ),
    )
    renderRoute('/entrar')

    expect(await screen.findByRole('link', { name: 'Entrar com GitHub' })).toHaveAttribute(
      'href',
      '/oauth2/authorization/github',
    )
    expect(screen.getByRole('link', { name: 'Entrar com Google' })).toBeVisible()
  })

  it('explains a failed login and a server without providers', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => jsonResponse(200, [])),
    )
    renderRoute('/entrar?erro=login')

    expect(screen.getByRole('alert')).toHaveTextContent('Não foi possível concluir o login')
    expect(await screen.findByText(/login ainda não foi configurado/)).toBeVisible()
  })

  it('shows the user in the header and logs out', async () => {
    const fetchMock = vi.fn<(url: string, init?: RequestInit) => Promise<Response>>(
      async () => new Response(null, { status: 204 }),
    )
    vi.stubGlobal('fetch', fetchMock)
    document.cookie = 'XSRF-TOKEN=abc%3D'
    renderRoute('/', { id: 'u1', provider: 'GitHub', name: 'Dev Teste' })

    expect(screen.getByText('Dev Teste')).toBeVisible()
    await userEvent.click(screen.getByRole('button', { name: 'Sair' }))

    await waitFor(() => expect(screen.getByRole('link', { name: 'Entrar' })).toBeVisible())
    const logout = fetchMock.mock.calls.find(([url]) => url === '/api/auth/logout')
    expect(logout?.[1]?.method).toBe('POST')
    expect(new Headers(logout?.[1]?.headers).get('X-XSRF-TOKEN')).toBe('abc=')
  })
})
