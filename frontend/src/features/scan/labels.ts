import type { FindingResponseSeverity } from '@/api/generated/model'

export type Severity = FindingResponseSeverity

export const SEVERITY_ORDER: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']

export const SEVERITY_LABEL: Record<Severity, string> = {
  CRITICAL: 'Crítica',
  HIGH: 'Alta',
  MEDIUM: 'Média',
  LOW: 'Baixa',
  INFO: 'Informativa',
}

/** Badge colors; text and background keep contrast in light and dark themes. */
export const SEVERITY_CLASS: Record<Severity, string> = {
  CRITICAL: 'bg-red-700 text-white',
  HIGH: 'bg-orange-600 text-white',
  MEDIUM: 'bg-amber-400 text-amber-950',
  LOW: 'bg-sky-100 text-sky-900 dark:bg-sky-900 dark:text-sky-100',
  INFO: 'bg-muted text-muted-foreground',
}

export const GRADE_CLASS: Record<string, string> = {
  A: 'bg-emerald-600 text-white',
  B: 'bg-lime-600 text-white',
  C: 'bg-amber-400 text-amber-950',
  D: 'bg-orange-600 text-white',
  F: 'bg-red-700 text-white',
}

/** OWASP Top 10:2025, names in pt-BR. */
export const OWASP_LABEL: Record<string, string> = {
  'A01:2025': 'Quebra de controle de acesso',
  'A02:2025': 'Configuração de segurança incorreta',
  'A03:2025': 'Falhas na cadeia de suprimentos de software',
  'A04:2025': 'Falhas criptográficas',
  'A05:2025': 'Injeção',
  'A06:2025': 'Design inseguro',
  'A07:2025': 'Falhas de autenticação',
  'A08:2025': 'Falhas de integridade de software ou dados',
  'A09:2025': 'Falhas de registro e alerta de segurança',
  'A10:2025': 'Tratamento incorreto de condições excepcionais',
}

export const MODULE_LABEL: Record<string, string> = {
  headers: 'Cabeçalhos HTTP',
  cookies: 'Cookies',
  tls: 'TLS e certificado',
  email: 'E-mail (SPF, DMARC e DKIM)',
  'js-libs': 'Bibliotecas JavaScript',
  'js-secrets': 'Chaves expostas no JavaScript',
  content: 'Conteúdo da página (SRI e conteúdo misto)',
  dns: 'DNS (CAA e DNSSEC)',
  cors: 'CORS',
  nuclei: 'Nuclei',
  zap: 'ZAP',
  'safe-browsing': 'Google Safe Browsing',
  lighthouse: 'Lighthouse (PageSpeed Insights)',
  'access-control': 'Controle de acesso (scan autenticado)',
  domain: 'Verificação do domínio',
}

export const SCAN_TYPE_LABEL: Record<string, string> = {
  PASSIVE: 'Scan passivo',
  ACTIVE: 'Scan ativo',
}

export const REMEDIATION_LABEL: Record<string, string> = {
  geral: 'Como corrigir',
  nginx: 'Nginx',
  apache: 'Apache',
  spring: 'Spring',
  express: 'Express',
  dns: 'DNS',
  npm: 'npm',
  html: 'HTML',
  'sem-email': 'Se o domínio não envia e-mail',
}

export function owaspLabel(category: string | undefined): string {
  if (!category) return 'Sem categoria'
  const name = OWASP_LABEL[category]
  return name ? `${category.slice(0, 3)} · ${name}` : category
}
