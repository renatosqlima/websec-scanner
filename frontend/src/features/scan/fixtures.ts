import type { FindingResponse, ScanResponse } from '@/api/generated/model'

export const SCAN_ID = '123e4567-e89b-12d3-a456-426614174000'

export function finding(overrides: Partial<FindingResponse> = {}): FindingResponse {
  return {
    id: crypto.randomUUID(),
    module: 'headers',
    checkId: 'headers.hsts-missing',
    severity: 'MEDIUM',
    owaspCategory: 'A02:2025',
    title: 'Cabeçalho HSTS ausente',
    description: 'O site não obriga o navegador a usar sempre HTTPS.',
    impact: 'Um atacante na mesma rede pode forçar a conexão sem criptografia.',
    remediation: { nginx: 'add_header Strict-Transport-Security "max-age=31536000" always;' },
    references: ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Strict-Transport-Security'],
    evidence: {},
    ...overrides,
  }
}

export function scan(overrides: Partial<ScanResponse> = {}): ScanResponse {
  return {
    id: SCAN_ID,
    url: 'https://exemplo.com/',
    host: 'exemplo.com',
    type: 'PASSIVE',
    status: 'COMPLETED',
    score: 79,
    grade: 'C',
    moduleErrors: {},
    createdAt: '2026-12-05T21:00:00Z',
    startedAt: '2026-12-05T21:00:01Z',
    finishedAt: '2026-12-05T21:00:30Z',
    expiresAt: '2026-12-12T21:00:00Z',
    scheduled: false,
    authenticated: false,
    findings: [],
    ...overrides,
  }
}
