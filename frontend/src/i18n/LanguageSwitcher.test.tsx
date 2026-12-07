import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { getLocale, setLocale } from '@/i18n'
import { jsonResponse, renderRoute } from '@/test/render'

describe('language', () => {
  beforeEach(() => {
    setLocale('en')
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(jsonResponse(200, {}))
  })
  afterEach(() => vi.restoreAllMocks())

  it('shows English by default and switches to Portuguese', async () => {
    renderRoute('/')
    expect(screen.getByRole('heading', { name: /test the security/i })).toBeVisible()
    expect(screen.getByLabelText('Application URL')).toBeInTheDocument()

    await userEvent.click(screen.getByRole('button', { name: 'Português' }))

    expect(getLocale()).toBe('pt-BR')
    expect(document.documentElement.lang).toBe('pt-BR')
    expect(screen.getByRole('heading', { name: /teste a segurança/i })).toBeVisible()
    expect(localStorage.getItem('websec-locale')).toBe('pt-BR')
  })

  it('sends the language to the API', async () => {
    renderRoute('/')
    await waitFor(() => expect(fetch).toHaveBeenCalled())
    const init = vi.mocked(fetch).mock.calls[0][1]
    expect(new Headers(init?.headers).get('Accept-Language')).toBe('en')
  })
})
