package com.websecscanner.scan;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.tags.Tag;
import com.websecscanner.security.ScanRateLimiter;
import com.websecscanner.security.turnstile.TurnstileGuard;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import java.net.URI;
import java.util.UUID;
import org.springframework.context.annotation.Profile;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@Tag(name = "scans")
@RequestMapping(path = "/api/scans", produces = "application/json")
@Profile("api")
public class ScanController {

    private final ScanService scanService;
    private final ScanRateLimiter rateLimiter;
    private final TurnstileGuard turnstile;

    public ScanController(ScanService scanService, ScanRateLimiter rateLimiter, TurnstileGuard turnstile) {
        this.scanService = scanService;
        this.rateLimiter = rateLimiter;
        this.turnstile = turnstile;
    }

    /** Queues an anonymous passive scan. Returns 202 with the scan; poll GET /api/scans/{id}. */
    @PostMapping
    @Operation(operationId = "createScan", summary = "Cria um scan passivo anônimo")
    @ApiResponse(responseCode = "202", description = "Scan criado e na fila")
    @ApiResponse(responseCode = "400", description = "Dados inválidos ou verificação anti-robô recusada (reason TURNSTILE_FAILED)",
            content = @Content(mediaType = "application/problem+json", schema = @Schema(implementation = ProblemDetail.class)))
    @ApiResponse(responseCode = "403", description = "Scan ativo sem login",
            content = @Content(mediaType = "application/problem+json", schema = @Schema(implementation = ProblemDetail.class)))
    @ApiResponse(responseCode = "429", description = "Limite de scans atingido (header Retry-After)",
            content = @Content(mediaType = "application/problem+json", schema = @Schema(implementation = ProblemDetail.class)))
    @ApiResponse(responseCode = "503", description = "Verificação anti-robô indisponível",
            content = @Content(mediaType = "application/problem+json", schema = @Schema(implementation = ProblemDetail.class)))
    @ApiResponse(responseCode = "422", description = "Alvo não permitido (campo reason)",
            content = @Content(mediaType = "application/problem+json", schema = @Schema(implementation = ProblemDetail.class)))
    public ResponseEntity<ScanResponse> create(@Valid @RequestBody CreateScanRequest request,
            HttpServletRequest http) {
        // Cheapest check first: the limit also caps how many siteverify calls a client can cause.
        rateLimiter.consume(http.getRemoteAddr());
        turnstile.check(request.turnstileToken(), http.getRemoteAddr());
        ScanResponse scan = scanService.createAnonymous(request);
        return ResponseEntity.accepted().location(URI.create("/api/scans/" + scan.id())).body(scan);
    }

    @GetMapping("/{id}")
    @Operation(operationId = "getScan", summary = "Consulta um scan anônimo e seus achados")
    @ApiResponse(responseCode = "200", description = "Scan com os achados")
    @ApiResponse(responseCode = "404", description = "Scan não encontrado ou expirado",
            content = @Content(mediaType = "application/problem+json", schema = @Schema(implementation = ProblemDetail.class)))
    public ScanResponse get(@PathVariable UUID id) {
        return scanService.getAnonymous(id);
    }
}
