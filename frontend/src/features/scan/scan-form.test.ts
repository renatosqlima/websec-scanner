import { ptBR } from '@/i18n/pt-BR'
import { normalizeUrl, scanFormSchema as schemaFor } from './scan-form'

const scanFormSchema = schemaFor(ptBR)

describe('scan form', () => {
  it('adds https:// when only the domain is typed', () => {
    expect(normalizeUrl(' exemplo.com ')).toBe('https://exemplo.com')
    expect(normalizeUrl('http://exemplo.com')).toBe('http://exemplo.com')
  })

  it('accepts http and https URLs with a domain', () => {
    expect(scanFormSchema.parse({ url: 'exemplo.com.br/loja' }).url).toBe(
      'https://exemplo.com.br/loja',
    )
  })

  it.each([
    ['', 'Informe a URL.'],
    ['ftp://exemplo.com', 'Informe uma URL válida, como https://exemplo.com.'],
    ['localhost', 'Informe uma URL válida, como https://exemplo.com.'],
    ['https://exa mple.com', 'Informe uma URL válida, como https://exemplo.com.'],
  ])('rejects %j', (url, message) => {
    const result = scanFormSchema.safeParse({ url })
    expect(result.success).toBe(false)
    expect(result.error?.issues[0].message).toBe(message)
  })
})
