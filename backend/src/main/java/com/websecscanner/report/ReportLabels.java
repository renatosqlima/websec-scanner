package com.websecscanner.report;

import com.websecscanner.finding.Severity;
import com.websecscanner.i18n.Languages;
import com.websecscanner.scan.FindingChange;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Names and fixed texts of the PDF, in English and pt-BR. The names are the same as in
 * frontend/src/i18n/en.ts and pt-BR.ts: change one, change the other.
 */
public record ReportLabels(
        Locale locale,
        Map<Severity, String> severity,
        Map<String, String> owasp,
        Map<String, String> module,
        Map<String, String> scanType,
        Map<String, String> remediation,
        Map<FindingChange, String> change,
        String noCategory,
        String dateTimePattern,
        String filePrefix,
        Text text) {

    /** The fixed texts of templates/pdf/report.html. */
    public record Text(
            String lang,
            String titlePrefix,
            String page,
            String generatedAt,
            String score,
            String finishedAt,
            String comparisonTitle,
            String fixedTitle,
            String skippedPrefix,
            String errorsTitle,
            String errorsNote,
            String cleanTitle,
            String cleanText,
            String severityGroup,
            String impact,
            String remediation,
            String evidence,
            String disclaimer) {
    }

    public static final ReportLabels ENGLISH = new ReportLabels(
            Locale.ENGLISH,
            Map.of(Severity.CRITICAL, "Critical", Severity.HIGH, "High", Severity.MEDIUM, "Medium",
                    Severity.LOW, "Low", Severity.INFO, "Info"),
            Map.ofEntries(
                    Map.entry("A01:2025", "Broken Access Control"),
                    Map.entry("A02:2025", "Security Misconfiguration"),
                    Map.entry("A03:2025", "Software Supply Chain Failures"),
                    Map.entry("A04:2025", "Cryptographic Failures"),
                    Map.entry("A05:2025", "Injection"),
                    Map.entry("A06:2025", "Insecure Design"),
                    Map.entry("A07:2025", "Authentication Failures"),
                    Map.entry("A08:2025", "Software or Data Integrity Failures"),
                    Map.entry("A09:2025", "Security Logging and Alerting Failures"),
                    Map.entry("A10:2025", "Mishandling of Exceptional Conditions")),
            Map.ofEntries(
                    Map.entry("headers", "HTTP headers"),
                    Map.entry("cookies", "Cookies"),
                    Map.entry("tls", "TLS and certificate"),
                    Map.entry("email", "Email (SPF, DMARC and DKIM)"),
                    Map.entry("js-libs", "JavaScript libraries"),
                    Map.entry("js-secrets", "Secrets in JavaScript"),
                    Map.entry("content", "Page content (SRI and mixed content)"),
                    Map.entry("dns", "DNS (CAA and DNSSEC)"),
                    Map.entry("cors", "CORS"),
                    Map.entry("subdomains", "Subdomains (takeover)"),
                    Map.entry("security-txt", "security.txt"),
                    Map.entry("waf", "WAF and CDN"),
                    Map.entry("zone-transfer", "DNS zone transfer (AXFR)"),
                    Map.entry("nuclei", "Nuclei"),
                    Map.entry("zap", "ZAP"),
                    Map.entry("safe-browsing", "Google Safe Browsing"),
                    Map.entry("lighthouse", "Lighthouse (PageSpeed Insights)"),
                    Map.entry("access-control", "Access control (authenticated scan)"),
                    Map.entry("domain", "Domain verification")),
            Map.of("PASSIVE", "Passive scan", "ACTIVE", "Active scan"),
            Map.of("geral", "How to fix", "nginx", "Nginx", "apache", "Apache", "spring", "Spring",
                    "express", "Express", "dns", "DNS", "npm", "npm", "html", "HTML",
                    "sem-email", "If the domain sends no email"),
            Map.of(FindingChange.NEW, "New", FindingChange.PERSISTENT, "Persistent"),
            "No category",
            "dd MMM yyyy 'at' HH:mm",
            "report-",
            new Text(
                    "en",
                    "Security report for",
                    "\"Page \" counter(page) \" of \" counter(pages)",
                    "report generated on",
                    "score {0} of 100",
                    "finished on",
                    "Comparison with the previous scan",
                    "Fixed since the previous scan",
                    "Left out of the comparison because they failed in one of the scans:",
                    "Some checks could not be run",
                    "The grade only counts the checks that finished.",
                    "No problems found",
                    "The checks found nothing to fix on this site.",
                    "{0} severity",
                    "Risk",
                    "How to fix",
                    "Evidence",
                    "Categories follow the OWASP Top 10:2025. This report shows what the automated checks found at "
                            + "the time of the scan; it does not guarantee that there are no other flaws."));

    public static final ReportLabels PORTUGUESE = new ReportLabels(
            Languages.PORTUGUESE,
            Map.of(Severity.CRITICAL, "Crítica", Severity.HIGH, "Alta", Severity.MEDIUM, "Média",
                    Severity.LOW, "Baixa", Severity.INFO, "Informativa"),
            Map.ofEntries(
                    Map.entry("A01:2025", "Quebra de controle de acesso"),
                    Map.entry("A02:2025", "Configuração de segurança incorreta"),
                    Map.entry("A03:2025", "Falhas na cadeia de suprimentos de software"),
                    Map.entry("A04:2025", "Falhas criptográficas"),
                    Map.entry("A05:2025", "Injeção"),
                    Map.entry("A06:2025", "Design inseguro"),
                    Map.entry("A07:2025", "Falhas de autenticação"),
                    Map.entry("A08:2025", "Falhas de integridade de software ou dados"),
                    Map.entry("A09:2025", "Falhas de registro e alerta de segurança"),
                    Map.entry("A10:2025", "Tratamento incorreto de condições excepcionais")),
            Map.ofEntries(
                    Map.entry("headers", "Cabeçalhos HTTP"),
                    Map.entry("cookies", "Cookies"),
                    Map.entry("tls", "TLS e certificado"),
                    Map.entry("email", "E-mail (SPF, DMARC e DKIM)"),
                    Map.entry("js-libs", "Bibliotecas JavaScript"),
                    Map.entry("js-secrets", "Chaves expostas no JavaScript"),
                    Map.entry("content", "Conteúdo da página (SRI e conteúdo misto)"),
                    Map.entry("dns", "DNS (CAA e DNSSEC)"),
                    Map.entry("cors", "CORS"),
                    Map.entry("subdomains", "Subdomínios (takeover)"),
                    Map.entry("security-txt", "security.txt"),
                    Map.entry("waf", "WAF e CDN"),
                    Map.entry("zone-transfer", "Transferência de zona DNS (AXFR)"),
                    Map.entry("nuclei", "Nuclei"),
                    Map.entry("zap", "ZAP"),
                    Map.entry("safe-browsing", "Google Safe Browsing"),
                    Map.entry("lighthouse", "Lighthouse (PageSpeed Insights)"),
                    Map.entry("access-control", "Controle de acesso (scan autenticado)"),
                    Map.entry("domain", "Verificação do domínio")),
            Map.of("PASSIVE", "Scan passivo", "ACTIVE", "Scan ativo"),
            Map.of("geral", "Como corrigir", "nginx", "Nginx", "apache", "Apache", "spring", "Spring",
                    "express", "Express", "dns", "DNS", "npm", "npm", "html", "HTML",
                    "sem-email", "Se o domínio não envia e-mail"),
            Map.of(FindingChange.NEW, "Novo", FindingChange.PERSISTENT, "Persistente"),
            "Sem categoria",
            "dd/MM/yyyy 'às' HH:mm",
            "relatorio-",
            new Text(
                    "pt-BR",
                    "Relatório de segurança de",
                    "\"Página \" counter(page) \" de \" counter(pages)",
                    "relatório gerado em",
                    "pontuação {0} de 100",
                    "concluído em",
                    "Comparação com o scan anterior",
                    "Corrigidos desde o scan anterior",
                    "Ficaram fora da comparação, porque falharam em um dos scans:",
                    "Algumas verificações não puderam ser feitas",
                    "A nota considera só as verificações que terminaram.",
                    "Nenhum problema encontrado",
                    "As verificações não acharam nada para corrigir neste site.",
                    "Severidade {0}",
                    "Risco",
                    "Como corrigir",
                    "Evidência",
                    "Categorias segundo o OWASP Top 10:2025. Este relatório mostra o que as verificações automáticas "
                            + "encontraram no momento do scan; ele não garante a ausência de outras falhas."));

    public static ReportLabels of(Locale locale) {
        return Languages.isPortuguese(locale) ? PORTUGUESE : ENGLISH;
    }

    public String owaspLabel(String category) {
        if (category == null) {
            return noCategory;
        }
        String name = owasp.get(category);
        return name == null ? category : category.substring(0, 3) + " · " + name;
    }

    public String severityGroup(Severity s) {
        String name = severity.get(s);
        return text.severityGroup().replace("{0}", locale == Locale.ENGLISH ? name : name.toLowerCase(locale));
    }

    public String score(int score) {
        return text.score().replace("{0}", Integer.toString(score));
    }

    /** "Compared with the scan of ... (grade C, 70 points): 1 new, ..." */
    public String comparisonSummary(String date, String grade, Integer score, int newCount, int fixed, int persistent) {
        if (this == PORTUGUESE) {
            return "Em relação ao scan de " + date + " (nota " + grade + ", " + score + " pontos): " + newCount
                    + " achado(s) novo(s), " + fixed + " corrigido(s) e " + persistent + " persistente(s).";
        }
        return "Compared with the scan of " + date + " (grade " + grade + ", " + score + " points): " + newCount
                + " new, " + fixed + " fixed and " + persistent + " persistent finding(s).";
    }

    public String skipped(List<String> modules) {
        return text.skippedPrefix() + " " + String.join(", ", modules) + ".";
    }

    public DateTimeFormatter dateTimeFormatter() {
        return DateTimeFormatter.ofPattern(dateTimePattern, locale);
    }
}
