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

  it('offers the PDF and compares with the previous scan of the site', async () => {
    const previousId = '00000000-0000-4000-8000-000000000001'
    const current = scan({
      expiresAt: undefined,
      findings: [
        finding({ change: 'NEW' }),
        finding({ title: 'Cookie sem HttpOnly', change: 'PERSISTENT' }),
      ],
      comparison: {
        previousScanId: previousId,
        previousScore: 70,
        previousGrade: 'D',
        previousFinishedAt: '2026-12-01T21:00:30Z',
        newCount: 1,
        persistentCount: 1,
        fixed: [finding({ title: 'Certificado expirado', change: 'FIXED' })],
        skippedModules: ['tls'],
      },
    })
    const history = [
      { ...current, findings: undefined, comparison: undefined },
      { ...current, id: previousId, score: 70, grade: 'D', createdAt: '2026-12-01T21:00:00Z' },
      { ...current, id: 'outro', host: 'outro.com', createdAt: '2026-11-01T21:00:00Z' },
    ]
    vi.stubGlobal(
      'fetch',
      vi.fn((url: string) =>
        Promise.resolve(jsonResponse(200, url === '/api/scans' ? history : current)),
      ),
    )
    renderRoute(`/scans/${SCAN_ID}`, { id: 'u1', name: 'Alice', provider: 'github' })

    expect(await screen.findByRole('link', { name: 'Baixar PDF' })).toHaveAttribute(
      'href',
      `/api/scans/${SCAN_ID}/report.pdf?lang=pt-BR`,
    )
    const comparison = screen.getByRole('region', { name: 'Desde o scan anterior' })
    expect(within(comparison).getByText('Certificado expirado')).toBeInTheDocument()
    expect(within(comparison).getByText(/TLS e certificado/)).toBeVisible()
    expect(within(comparison).getByRole('link')).toHaveAttribute('href', `/scans/${previousId}`)
    expect(screen.getAllByText('Novo')).toHaveLength(1)

    const chart = await screen.findByRole('region', { name: 'Evolução da nota de exemplo.com' })
    const rows = within(chart).getAllByRole('row')
    expect(rows).toHaveLength(3) // header + the two scans of exemplo.com, oldest first
    expect(rows[1]).toHaveTextContent('D70')
    expect(rows[2]).toHaveTextContent('C79')
  })

  it('shows live module progress from the event stream and loads the report when it ends', async () => {
    class FakeEventSource {
      static last: FakeEventSource
      listeners: Record<string, (e: MessageEvent<string>) => void> = {}
      onopen: (() => void) | null = null
      onerror: (() => void) | null = null
      closed = false
      url: string
      constructor(url: string) {
        this.url = url
        FakeEventSource.last = this
      }
      addEventListener(name: string, listener: (e: MessageEvent<string>) => void) {
        this.listeners[name] = listener
      }
      close() {
        this.closed = true
      }
      emit(data: unknown) {
        this.listeners.progress(new MessageEvent('progress', { data: JSON.stringify(data) }))
      }
    }
    vi.stubGlobal('EventSource', FakeEventSource)
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse(200, scan({ status: 'RUNNING', grade: undefined })))
      .mockImplementation(() => Promise.resolve(jsonResponse(200, scan({ findings: [finding()] }))))
    vi.stubGlobal('fetch', fetchMock)
    renderRoute(`/scans/${SCAN_ID}`)

    expect(await screen.findByText('Analisando o site')).toBeVisible()
    const source = FakeEventSource.last
    expect(source.url).toBe(`/api/scans/${SCAN_ID}/events`)
    act(() => {
      source.onopen?.()
      source.emit({
        status: 'RUNNING',
        modules: [
          { id: 'headers', state: 'DONE' },
          { id: 'tls', state: 'RUNNING' },
          { id: 'email', state: 'PENDING' },
        ],
      })
    })
    expect(screen.getByText('1 de 3 verificações concluídas')).toBeVisible()
    const checks = screen.getByRole('list', { name: 'Verificações' })
    expect(within(checks).getByText('TLS e certificado')).toBeVisible()
    expect(within(checks).getByLabelText('em andamento')).toBeInTheDocument()

    act(() => source.emit({ status: 'COMPLETED', modules: [] }))
    expect(await screen.findByRole('heading', { name: 'Relatório de exemplo.com' })).toBeVisible()
    expect(source.closed).toBe(true)
  })

  it('shows Lighthouse scores apart from the security findings', async () => {
    const lighthouse = finding({
      module: 'lighthouse',
      checkId: 'lighthouse.scores',
      severity: 'INFO',
      owaspCategory: undefined,
      title: 'Desempenho, acessibilidade e SEO (Lighthouse)',
      evidence: {
        scores: { performance: 99, accessibility: 75, bestPractices: 40, seo: 80 },
        metrics: { lcp: '0,9 s', cls: '0' },
        failing: { accessibility: ['O documento não tem um ponto de referência principal.'] },
      },
    })
    vi.stubGlobal(
      'fetch',
      vi.fn(() => Promise.resolve(jsonResponse(200, scan({ findings: [finding(), lighthouse] })))),
    )
    renderRoute(`/scans/${SCAN_ID}`)

    const card = await screen.findByRole('region', { name: 'Desempenho e acessibilidade' })
    expect(within(card).getByLabelText('Desempenho: 99 de 100 (bom)')).toBeVisible()
    expect(within(card).getByLabelText('Práticas recomendadas: 40 de 100 (ruim)')).toBeVisible()
    expect(within(card).getByText('0,9 s')).toBeVisible()
    expect(within(card).getByText('Acessibilidade: 1 item a corrigir')).toBeVisible()
    expect(screen.getByRole('heading', { name: '1 achado' })).toBeVisible()
    expect(screen.queryByText('Desempenho, acessibilidade e SEO (Lighthouse)')).toBeNull()
  })
})
