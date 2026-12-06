package com.websecscanner.target;

import com.websecscanner.auth.UserAccounts;
import com.websecscanner.target.TargetDtos.CreateTargetRequest;
import com.websecscanner.target.TargetDtos.MonitoringRequest;
import com.websecscanner.target.TargetDtos.TargetResponse;
import com.websecscanner.target.TargetDtos.VerifyTargetRequest;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import java.net.URI;
import java.util.List;
import java.util.UUID;
import org.springframework.context.annotation.Profile;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Sites of the logged-in user and the proof that they own them. */
@RestController
@Tag(name = "targets")
@RequestMapping(path = "/api/targets", produces = "application/json")
@Profile("api")
public class TargetController {

    private final TargetService service;
    private final UserAccounts accounts;

    public TargetController(TargetService service, UserAccounts accounts) {
        this.service = service;
        this.accounts = accounts;
    }

    @GetMapping
    @Operation(operationId = "listTargets", summary = "Sites do usuário")
    public List<TargetResponse> list(Authentication auth) {
        return service.list(accounts.requireId(auth));
    }

    @PostMapping
    @Operation(operationId = "createTarget", summary = "Cadastra um site (ainda não verificado)")
    @ApiResponse(responseCode = "201", description = "Site cadastrado, com as instruções de verificação")
    @ApiResponse(responseCode = "409", description = "Site já cadastrado ou limite atingido",
            content = @Content(mediaType = "application/problem+json", schema = @Schema(implementation = ProblemDetail.class)))
    @ApiResponse(responseCode = "422", description = "Domínio não permitido (campo reason)",
            content = @Content(mediaType = "application/problem+json", schema = @Schema(implementation = ProblemDetail.class)))
    public ResponseEntity<TargetResponse> create(@Valid @RequestBody CreateTargetRequest request, Authentication auth) {
        TargetResponse target = service.create(accounts.requireId(auth), request.host());
        return ResponseEntity.created(URI.create("/api/targets/" + target.id())).body(target);
    }

    @GetMapping("/{id}")
    @Operation(operationId = "getTarget", summary = "Um site do usuário")
    @ApiResponse(responseCode = "404", description = "Não encontrado",
            content = @Content(mediaType = "application/problem+json", schema = @Schema(implementation = ProblemDetail.class)))
    public TargetResponse get(@PathVariable UUID id, Authentication auth) {
        return service.get(accounts.requireId(auth), id);
    }

    @PostMapping(path = "/{id}/verify", consumes = "application/json")
    @Operation(operationId = "verifyTarget", summary = "Confere o registro DNS ou o arquivo .well-known")
    @ApiResponse(responseCode = "200", description = "Verificado")
    @ApiResponse(responseCode = "422", description = "Prova não encontrada (campo reason)",
            content = @Content(mediaType = "application/problem+json", schema = @Schema(implementation = ProblemDetail.class)))
    @ApiResponse(responseCode = "429", description = "Muitas tentativas",
            content = @Content(mediaType = "application/problem+json", schema = @Schema(implementation = ProblemDetail.class)))
    public TargetResponse verify(@PathVariable UUID id, @Valid @RequestBody VerifyTargetRequest request,
            Authentication auth) {
        return service.verify(accounts.requireId(auth), id, request.method());
    }

    @PutMapping(path = "/{id}/monitoring", consumes = "application/json")
    @Operation(operationId = "setTargetMonitoring", summary = "Liga (com o tipo do scan) ou desliga o scan semanal de um site verificado")
    @ApiResponse(responseCode = "200", description = "Monitoramento atualizado")
    @ApiResponse(responseCode = "404", description = "Não encontrado",
            content = @Content(mediaType = "application/problem+json", schema = @Schema(implementation = ProblemDetail.class)))
    @ApiResponse(responseCode = "409", description = "Site não verificado",
            content = @Content(mediaType = "application/problem+json", schema = @Schema(implementation = ProblemDetail.class)))
    public TargetResponse setMonitoring(@PathVariable UUID id, @RequestBody MonitoringRequest request,
            Authentication auth) {
        return service.setMonitoring(accounts.requireId(auth), id, request.type());
    }

    @DeleteMapping("/{id}")
    @Operation(operationId = "deleteTarget", summary = "Remove um site")
    @ApiResponse(responseCode = "204", description = "Removido")
    public ResponseEntity<Void> delete(@PathVariable UUID id, Authentication auth) {
        service.delete(accounts.requireId(auth), id);
        return ResponseEntity.noContent().build();
    }
}
