import { act, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { jsonResponse, renderRoute } from '@/test/render'
import { finding, scan, SCAN_ID } from './fixtures'
import { POLL_INTERVAL_MS } from './scan-status'

describe('ScanPage', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    vi.useRealTimers()
  })

  it('polls while the scan runs and stops when it completes', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse(200, scan({ status: 'PENDING', grade: undefined })))
      .mockResolvedValueOnce(jsonResponse(200, scan({ status: 'RUNNING', grade: undefined })))
      .mockResolvedValue(jsonResponse(200, scan({ findings: [finding()] })))
    vi.stubGlobal('fetch', fetchMock)
    renderRoute(`/scans/${SCAN_ID}`)

    expect(await screen.findByText('Na fila')).toBeVisible()
    await act(() => vi.advanceTimersByTimeAsync(POLL_INTERVAL_MS))
    await vi.waitFor(() =>
      expect(screen.getByText('Analisando o site').closest('li')).toHaveAttribute(
        'aria-current',
        'step',
      ),
    )
    await act(() => vi.advanceTimersByTimeAsync(POLL_INTERVAL_MS))

    expect(await screen.findByRole('heading', { name: 'Relatório de exemplo.com' })).toBeVisible()
    expect(screen.getByLabelText('Nota C')).toBeVisible()
    const calls = fetchMock.mock.calls.length
    await act(() => vi.advanceTimersByTimeAsync(POLL_INTERVAL_MS * 3))
    expect(fetchMock.mock.calls.length).toBe(calls)
    expect(fetchMock.mock.calls[0][0]).toBe(`/api/scans/${SCAN_ID}`)
  })

  it('groups findings by severity and by OWASP category', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        jsonResponse(
          200,
          scan({
            findings: [
              finding(),
              finding({
                module: 'tls',
                checkId: 'tls.cert-expired',
                severity: 'HIGH',
                owaspCategory: 'A04:2025',
                title: 'Certificado expirado',
                remediation: { geral: 'Renove o certificado.' },
              }),
            ],
            moduleErrors: { email: 'O módulo não conseguiu concluir a verificação.' },
          }),
        ),
      ),
    )
    renderRoute(`/scans/${SCAN_ID}`)

    const high = await screen.findByRole('region', { name: /^Alta/ })
    expect(within(high).getByText('Certificado expirado')).toBeVisible()
    expect(screen.getByRole('region', { name: /^Média/ })).toBeVisible()
    expect(screen.getByText(/E-mail \(SPF, DMARC e DKIM\): O módulo não conseguiu/)).toBeVisible()

    await userEvent.click(screen.getByRole('button', { name: /Certificado expirado/ }))
    expect(screen.getByText('Renove o certificado.')).toBeVisible()

    await userEvent.click(screen.getByRole('tab', { name: 'Por categoria OWASP' }))
    expect(await screen.findByRole('region', { name: /A04 · Falhas criptográficas/ })).toBeVisible()
  })

  it('says when there is nothing to fix', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(jsonResponse(200, scan({ grade: 'A' }))))
    renderRoute(`/scans/${SCAN_ID}`)
    expect(await screen.findByText('Nenhum problema encontrado')).toBeVisible()
  })

  it('explains a failed scan', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        jsonResponse(
          200,
          scan({
            status: 'FAILED',
            grade: undefined,
            moduleErrors: { scan: 'Não foi possível acessar o site para analisá-lo.' },
          }),
        ),
      ),
    )
    renderRoute(`/scans/${SCAN_ID}`)
    expect(await screen.findByText('O scan não pôde ser concluído')).toBeVisible()
    expect(screen.getByText(/Não foi possível acessar o site/)).toBeVisible()
  })

  it('explains a missing or expired scan', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(jsonResponse(404, { status: 404, detail: 'Scan não encontrado.' })),
    )
    renderRoute(`/scans/${SCAN_ID}`)
    expect(await screen.findByText('Scan não encontrado')).toBeVisible()
    expect(screen.getByText(/expirou/)).toBeVisible()
  })
})
