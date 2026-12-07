package com.websecscanner.scan;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.tags.Tag;
import com.websecscanner.auth.AppUser;
import com.websecscanner.auth.UserAccounts;
import com.websecscanner.security.ScanRateLimiter;
import com.websecscanner.security.turnstile.TurnstileGuard;
import io.swagger.v3.oas.annotations.Hidden;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import com.websecscanner.report.ReportLabels;
import com.websecscanner.report.ReportPdfRenderer;
import java.net.URI;
import java.util.List;
import java.util.UUID;
import org.springframework.context.annotation.Profile;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.http.CacheControl;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

@RestController
@Tag(name = "scans")
@RequestMapping(path = "/api/scans", produces = "application/json")
@Profile("api")
public class ScanController {

    private final ScanService scanService;
    private final ScanRateLimiter rateLimiter;
    private final TurnstileGuard turnstile;
    private final UserAccounts accounts;
    private final ReportPdfRenderer pdf;
    private final ScanProgressHub progress;

    public ScanController(ScanService scanService, ScanRateLimiter rateLimiter, TurnstileGuard turnstile,
            UserAccounts accounts, ReportPdfRenderer pdf, ScanProgressHub progress) {
        this.progress = progress;
        this.scanService = scanService;
        this.rateLimiter = rateLimiter;
        this.turnstile = turnstile;
        this.accounts = accounts;
        this.pdf = pdf;
    }

    /**
     * Queues a scan. Returns 202 with the scan; poll GET /api/scans/{id}. Anonymous scans
     * need a Turnstile token and count per IP; a logged-in user's scan counts per user and goes to
     * the history.
     */
    @PostMapping
    @Operation(operationId = "createScan", summary = "Cria um scan passivo (anônimo ou do usuário logado) ou ativo (usuário logado, domínio verificado)")
    @ApiResponse(responseCode = "202", description = "Scan criado e na fila")
    @ApiResponse(responseCode = "400", description = "Dados inválidos ou verificação anti-robô recusada (reason TURNSTILE_FAILED)",
            content = @Content(mediaType = "application/problem+json", schema = @Schema(implementation = ProblemDetail.class)))
    @ApiResponse(responseCode = "403", description = "Scan ativo sem login (reason LOGIN_REQUIRED) ou em host não verificado (reason DOMAIN_NOT_VERIFIED)",
            content = @Content(mediaType = "application/problem+json", schema = @Schema(implementation = ProblemDetail.class)))
    @ApiResponse(responseCode = "429", description = "Limite de scans atingido (header Retry-After)",
            content = @Content(mediaType = "application/problem+json", schema = @Schema(implementation = ProblemDetail.class)))
    @ApiResponse(responseCode = "503", description = "Verificação anti-robô indisponível",
            content = @Content(mediaType = "application/problem+json", schema = @Schema(implementation = ProblemDetail.class)))
    @ApiResponse(responseCode = "422", description = "Alvo não permitido ou scan autenticado que não pode rodar (campo reason: ACTIVE_REQUIRED, NOT_CONFIGURED, OTHER_HOST, SAME_ACCOUNT)",
            content = @Content(mediaType = "application/problem+json", schema = @Schema(implementation = ProblemDetail.class)))
    public ResponseEntity<ScanResponse> create(@Valid @RequestBody CreateScanRequest request,
            HttpServletRequest http, Authentication auth) {
        UUID userId = accounts.current(auth).map(AppUser::getId).orElse(null);
        if (userId == null && request.type() == ScanType.ACTIVE) {
            // Before the rate limit and Turnstile: a request that can never run should cost nothing.
            throw new ActiveScanNotAllowedException(ActiveScanNotAllowedException.Reason.LOGIN_REQUIRED);
        }
        if (userId != null) {
            rateLimiter.consumeForUser(userId);
        } else {
            // Cheapest check first: the limit also caps how many siteverify calls a client can cause.
            rateLimiter.consume(http.getRemoteAddr());
            turnstile.check(request.turnstileToken(), http.getRemoteAddr());
        }
        ScanResponse scan = scanService.create(request, userId);
        return ResponseEntity.accepted().location(URI.create("/api/scans/" + scan.id())).body(scan);
    }

    @GetMapping
    @Operation(operationId = "listScans", summary = "Histórico de scans do usuário (os 100 mais recentes)")
    public List<ScanSummary> history(Authentication auth) {
        return scanService.history(accounts.requireId(auth));
    }

    @GetMapping("/{id}")
    @Operation(operationId = "getScan", summary = "Consulta um scan (anônimo ou do usuário logado) e seus achados")
    @ApiResponse(responseCode = "200", description = "Scan com os achados")
    @ApiResponse(responseCode = "404", description = "Scan não encontrado ou expirado",
            content = @Content(mediaType = "application/problem+json", schema = @Schema(implementation = ProblemDetail.class)))
    public ScanResponse get(@PathVariable UUID id, Authentication auth) {
        return scanService.get(id, accounts.current(auth).map(AppUser::getId).orElse(null));
    }

    /** The finished report as a PDF; same access rules as GET /api/scans/{id}. */
    @GetMapping(path = "/{id}/report.pdf", produces = MediaType.APPLICATION_PDF_VALUE)
    @Operation(operationId = "getScanReportPdf", summary = "Baixa o relatório de um scan concluído em PDF")
    @ApiResponse(responseCode = "200", description = "Relatório em PDF",
            content = @Content(mediaType = MediaType.APPLICATION_PDF_VALUE, schema = @Schema(type = "string", format = "binary")))
    @ApiResponse(responseCode = "404", description = "Scan não encontrado ou expirado",
            content = @Content(mediaType = "application/problem+json", schema = @Schema(implementation = ProblemDetail.class)))
    @ApiResponse(responseCode = "409", description = "O scan ainda não terminou ou falhou",
            content = @Content(mediaType = "application/problem+json", schema = @Schema(implementation = ProblemDetail.class)))
    public ResponseEntity<byte[]> reportPdf(@PathVariable UUID id, Authentication auth) {
        ScanResponse scan = scanService.get(id, accounts.current(auth).map(AppUser::getId).orElse(null));
        if (scan.status() != ScanStatus.COMPLETED) {
            throw new ReportNotReadyException();
        }
        String date = scan.finishedAt() == null ? "" : "-" + scan.finishedAt().toString().substring(0, 10);
        // The host passed the TargetGuard: letters, digits, dots and hyphens only.
        // The language comes from ?lang= or Accept-Language, like the texts ScanService already filled in.
        ReportLabels labels = ReportLabels.of(LocaleContextHolder.getLocale());
        String filename = labels.filePrefix() + scan.host() + date + ".pdf";
        return ResponseEntity.ok()
                .contentType(MediaType.APPLICATION_PDF)
                .header(HttpHeaders.CONTENT_DISPOSITION, ContentDisposition.attachment().filename(filename).build().toString())
                .cacheControl(CacheControl.noStore())
                .body(pdf.render(scan, labels));
    }

    /**
     * Server-sent events with the scan's progress ({@code progress} events: status and module states)
     * until it finishes. Same access rules as GET /api/scans/{id}. Left out of the OpenAPI contract:
     * the generated client cannot consume a stream, so the frontend uses EventSource.
     */
    @Hidden
    @GetMapping(path = "/{id}/events", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public SseEmitter events(@PathVariable UUID id, Authentication auth, HttpServletResponse response) {
        ScanResponse scan = scanService.get(id, accounts.current(auth).map(AppUser::getId).orElse(null));
        // Nginx would otherwise buffer the stream and deliver it all at the end.
        response.setHeader("X-Accel-Buffering", "no");
        response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
        return progress.subscribe(scan);
    }
}
