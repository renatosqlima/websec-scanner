import { finding } from './fixtures'
import { ptBR } from '@/i18n/pt-BR'
import { countBySeverity, groupByOwasp, groupBySeverity } from './group'

const findings = [
  finding({ title: 'B', severity: 'LOW', owaspCategory: 'A04:2025' }),
  finding({ title: 'A', severity: 'HIGH', owaspCategory: 'A04:2025' }),
  finding({ title: 'C', severity: 'MEDIUM', owaspCategory: 'A02:2025' }),
  finding({ title: 'D', severity: 'LOW', owaspCategory: 'A02:2025' }),
]

describe('grouping', () => {
  it('groups by severity, worst first, skipping empty groups', () => {
    const groups = groupBySeverity(ptBR, findings)
    expect(groups.map((g) => g.label)).toEqual(['Alta', 'Média', 'Baixa'])
    expect(groups[2].findings.map((f) => f.title)).toEqual(['B', 'D'])
  })

  it('groups by OWASP category in numeric order, worst first inside', () => {
    const groups = groupByOwasp(ptBR, findings)
    expect(groups.map((g) => g.label)).toEqual([
      'A02 · Configuração de segurança incorreta',
      'A04 · Falhas criptográficas',
    ])
    expect(groups[1].findings.map((f) => f.title)).toEqual(['A', 'B'])
  })

  it('counts every severity', () => {
    expect(countBySeverity(findings).map((c) => c.count)).toEqual([0, 1, 1, 2, 0])
  })
})
