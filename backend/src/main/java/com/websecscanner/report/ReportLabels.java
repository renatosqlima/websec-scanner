package com.websecscanner.report;

import com.websecscanner.finding.Severity;
import java.util.Map;

/** pt-BR names shown in the PDF; the same texts as frontend/src/features/scan/labels.ts. */
public final class ReportLabels {

    public static final Map<Severity, String> SEVERITY = Map.of(
            Severity.CRITICAL, "Crítica",
            Severity.HIGH, "Alta",
            Severity.MEDIUM, "Média",
            Severity.LOW, "Baixa",
            Severity.INFO, "Informativa");

    public static final Map<String, String> OWASP = Map.ofEntries(
            Map.entry("A01:2025", "Quebra de controle de acesso"),
            Map.entry("A02:2025", "Configuração de segurança incorreta"),
            Map.entry("A03:2025", "Falhas na cadeia de suprimentos de software"),
            Map.entry("A04:2025", "Falhas criptográficas"),
            Map.entry("A05:2025", "Injeção"),
            Map.entry("A06:2025", "Design inseguro"),
            Map.entry("A07:2025", "Falhas de autenticação"),
            Map.entry("A08:2025", "Falhas de integridade de software ou dados"),
            Map.entry("A09:2025", "Falhas de registro e alerta de segurança"),
            Map.entry("A10:2025", "Tratamento incorreto de condições excepcionais"));

    public static final Map<String, String> MODULE = Map.ofEntries(
            Map.entry("headers", "Cabeçalhos HTTP"),
            Map.entry("cookies", "Cookies"),
            Map.entry("tls", "TLS e certificado"),
            Map.entry("email", "E-mail (SPF, DMARC e DKIM)"),
            Map.entry("js-libs", "Bibliotecas JavaScript"),
            Map.entry("js-secrets", "Chaves expostas no JavaScript"),
            Map.entry("content", "Conteúdo da página (SRI e conteúdo misto)"),
            Map.entry("dns", "DNS (CAA e DNSSEC)"),
            Map.entry("cors", "CORS"),
            Map.entry("nuclei", "Nuclei"),
            Map.entry("zap", "ZAP"),
            Map.entry("safe-browsing", "Google Safe Browsing"),
            Map.entry("lighthouse", "Lighthouse (PageSpeed Insights)"),
            Map.entry("access-control", "Controle de acesso (scan autenticado)"),
            Map.entry("domain", "Verificação do domínio"));

    public static final Map<String, String> SCAN_TYPE = Map.of(
            "PASSIVE", "Scan passivo",
            "ACTIVE", "Scan ativo");

    public static final Map<String, String> REMEDIATION = Map.of(
            "geral", "Como corrigir",
            "nginx", "Nginx",
            "apache", "Apache",
            "spring", "Spring",
            "express", "Express",
            "dns", "DNS",
            "npm", "npm",
            "html", "HTML",
            "sem-email", "Se o domínio não envia e-mail");

    private ReportLabels() {
    }

    public static String owasp(String category) {
        if (category == null) {
            return "Sem categoria";
        }
        String name = OWASP.get(category);
        return name == null ? category : category.substring(0, 3) + " · " + name;
    }
}
