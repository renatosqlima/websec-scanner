import { screen } from '@testing-library/react'
import { jsonResponse, renderRoute } from '@/test/render'
import { SCAN_ID } from './fixtures'

describe('HistoryPage', () => {
  afterEach(() => vi.unstubAllGlobals())

  it("lists the user's scans with grade and links to each report", async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () =>
        jsonResponse(200, [
          {
            id: SCAN_ID,
            url: 'https://exemplo.com/',
            host: 'exemplo.com',
            type: 'PASSIVE',
            status: 'COMPLETED',
            score: 92,
            grade: 'A',
            createdAt: '2026-12-05T21:00:00Z',
          },
          {
            id: 'outro',
            url: 'https://loja.exemplo.com/',
            host: 'loja.exemplo.com',
            type: 'PASSIVE',
            status: 'RUNNING',
            createdAt: '2026-12-05T22:00:00Z',
          },
        ]),
      ),
    )
    renderRoute('/historico', { id: 'u1', provider: 'GitHub', name: 'Dev' })

    const first = await screen.findByRole('link', { name: /exemplo\.com.*92\/100/s })
    expect(first).toHaveAttribute('href', `/scans/${SCAN_ID}`)
    expect(screen.getByLabelText('Nota A')).toBeVisible()
    expect(screen.getByText(/Analisando/)).toBeVisible()
  })
})
