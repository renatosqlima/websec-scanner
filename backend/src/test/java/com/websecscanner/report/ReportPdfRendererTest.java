package com.websecscanner.report;

import static org.assertj.core.api.Assertions.assertThat;

import com.websecscanner.finding.Severity;
import com.websecscanner.scan.FindingChange;
import com.websecscanner.scan.FindingResponse;
import com.websecscanner.scan.ScanComparison;
import com.websecscanner.scan.ScanResponse;
import com.websecscanner.scan.ScanStatus;
import com.websecscanner.scan.ScanType;
import java.io.IOException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.text.PDFTextStripper;
import org.junit.jupiter.api.Test;

class ReportPdfRendererTest {

    private static final Instant FINISHED = Instant.parse("2026-12-05T18:30:00Z");

    private final ReportPdfRenderer renderer = new ReportPdfRenderer(
            Clock.fixed(FINISHED.plusSeconds(3600), ZoneOffset.UTC), ZoneId.of("America/Sao_Paulo"));

    private static FindingResponse finding(String checkId, Severity severity, String title, Map<String, Object> evidence,
            FindingChange change) {
        return new FindingResponse(UUID.randomUUID(), "headers", checkId, severity, "A02:2025", title,
                "O site não obriga o navegador a usar sempre HTTPS.", "Um atacante pode forçar a conexão sem criptografia.",
                Map.of("nginx", "add_header Strict-Transport-Security \"max-age=31536000\" always;"),
                List.of("https://developer.mozilla.org/docs/Web/HTTP/Headers/Strict-Transport-Security"), evidence, change);
    }

    private static ScanResponse scan(List<FindingResponse> findings, ScanComparison comparison) {
        return new ScanResponse(UUID.randomUUID(), "https://loja.exemplo.com/", "loja.exemplo.com", ScanType.PASSIVE,
                ScanStatus.COMPLETED, 80, "B", Map.of("tls", "A verificação excedeu o tempo limite."),
                FINISHED.minusSeconds(60), FINISHED.minusSeconds(50), FINISHED, null, false, false, findings, comparison);
    }

    private static String text(byte[] pdf) throws IOException {
        try (PDDocument doc = Loader.loadPDF(pdf)) {
            return new PDFTextStripper().getText(doc);
        }
    }

    @Test
    void rendersFindingsInPortugueseWithTheComparison() throws IOException {
        FindingResponse hsts = finding("headers.hsts-missing", Severity.MEDIUM, "Cabeçalho HSTS ausente", Map.of(),
                FindingChange.NEW);
        FindingResponse fixed = finding("headers.csp-missing", Severity.MEDIUM, "Política de segurança de conteúdo ausente",
                Map.of(), FindingChange.FIXED);
        ScanComparison comparison = new ScanComparison(UUID.randomUUID(), 70, "C", FINISHED.minusSeconds(86_400),
                1, 0, List.of(fixed), List.of("tls"));

        byte[] pdf = renderer.render(scan(List.of(hsts), comparison), ReportLabels.PORTUGUESE);

        assertThat(new String(pdf, 0, 5)).isEqualTo("%PDF-");
        if (System.getProperty("report.preview") != null) {
            java.nio.file.Files.write(java.nio.file.Path.of(System.getProperty("report.preview")), pdf);
        }
        String text = text(pdf);
        assertThat(text).contains("Relatório de segurança de loja.exemplo.com", "Cabeçalho HSTS ausente",
                "concluído em 05/12/2026 às 15:30", "Comparação com o scan anterior",
                "Política de segurança de conteúdo ausente", "TLS e certificado: A verificação excedeu o tempo limite.",
                "A02 · Configuração de segurança incorreta", "Novo", "Página 1 de");
    }

    @Test
    void evidenceFromTheTargetIsPrintedAsTextNotMarkup() throws IOException {
        FindingResponse hostile = finding("headers.server-version", Severity.LOW, "Versão do servidor exposta",
                Map.of("server", "<img src=\"http://169.254.169.254/latest\"><b>nginx/1.18</b>"), null);

        String text = text(renderer.render(scan(List.of(hostile), null), ReportLabels.ENGLISH));

        assertThat(text).contains("<img src=").contains("<b>nginx/1.18</b>");
    }

    @Test
    void cleanScanSaysNothingWasFound() throws IOException {
        assertThat(text(renderer.render(scan(List.of(), null), ReportLabels.PORTUGUESE))).contains("Nenhum problema encontrado");
        assertThat(text(renderer.render(scan(List.of(), null), ReportLabels.ENGLISH))).contains("No problems found");
    }

    @Test
    void rendersTheFixedTextsInEnglish() throws IOException {
        FindingResponse hsts = finding("headers.hsts-missing", Severity.MEDIUM, "HSTS header missing", Map.of(),
                FindingChange.NEW);
        ScanComparison comparison = new ScanComparison(UUID.randomUUID(), 70, "C", FINISHED.minusSeconds(86_400),
                1, 0, List.of(), List.of("tls"));

        String text = text(renderer.render(scan(List.of(hsts), comparison), ReportLabels.ENGLISH));

        assertThat(text).contains("Security report for loja.exemplo.com", "HSTS header missing",
                "Passive scan · score 80 of 100 · finished on 05 Dec 2026 at 15:30", "Comparison with the previous scan",
                "1 new, 0 fixed and 0 persistent", "Left out of the comparison", "TLS and certificate",
                "Medium severity", "A02 · Security Misconfiguration", "New", "Page 1 of")
                .doesNotContain("Relatório", "Página");
    }
}
