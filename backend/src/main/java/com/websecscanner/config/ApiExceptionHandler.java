package com.websecscanner.config;

import com.websecscanner.scan.ActiveScanNotAllowedException;
import com.websecscanner.scan.AuthenticatedScanNotAllowedException;
import com.websecscanner.scan.ReportNotReadyException;
import com.websecscanner.scan.ScanNotFoundException;
import com.websecscanner.scan.TooManyStreamsException;
import com.websecscanner.security.RateLimitedException;
import com.websecscanner.security.TargetRejectedException;
import com.websecscanner.security.turnstile.TurnstileFailedException;
import com.websecscanner.target.TargetConflictException;
import com.websecscanner.target.TargetNotFoundException;
import com.websecscanner.target.VerificationFailedException;
import com.websecscanner.security.turnstile.TurnstileUnavailableException;
import java.util.Map;
import java.util.stream.Collectors;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.context.request.WebRequest;
import org.springframework.web.servlet.mvc.method.annotation.ResponseEntityExceptionHandler;

/** API errors as RFC 9457 ProblemDetail, with pt-BR messages. */
@RestControllerAdvice
public class ApiExceptionHandler extends ResponseEntityExceptionHandler {

    @ExceptionHandler(TargetRejectedException.class)
    ProblemDetail targetRejected(TargetRejectedException e) {
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(HttpStatus.UNPROCESSABLE_CONTENT, e.getMessage());
        problem.setTitle("Alvo não permitido");
        problem.setProperty("reason", e.reason().name());
        return problem;
    }

    @ExceptionHandler(RateLimitedException.class)
    ResponseEntity<ProblemDetail> rateLimited(RateLimitedException e) {
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(HttpStatus.TOO_MANY_REQUESTS, e.getMessage());
        problem.setTitle("Limite atingido");
        problem.setProperty("retryAfterSeconds", e.retryAfter().toSeconds());
        return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                .header(HttpHeaders.RETRY_AFTER, String.valueOf(e.retryAfter().toSeconds()))
                .body(problem);
    }

    @ExceptionHandler(TurnstileFailedException.class)
    ProblemDetail turnstileFailed(TurnstileFailedException e) {
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(HttpStatus.BAD_REQUEST, e.getMessage());
        problem.setTitle("Verificação anti-robô recusada");
        problem.setProperty("reason", "TURNSTILE_FAILED");
        return problem;
    }

    @ExceptionHandler(TurnstileUnavailableException.class)
    ProblemDetail turnstileUnavailable(TurnstileUnavailableException e) {
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(HttpStatus.SERVICE_UNAVAILABLE, e.getMessage());
        problem.setTitle("Verificação anti-robô indisponível");
        return problem;
    }

    @ExceptionHandler(TargetNotFoundException.class)
    ProblemDetail targetNotFound(TargetNotFoundException e) {
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(HttpStatus.NOT_FOUND, e.getMessage());
        problem.setTitle("Não encontrado");
        return problem;
    }

    @ExceptionHandler(TargetConflictException.class)
    ProblemDetail targetConflict(TargetConflictException e) {
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(HttpStatus.CONFLICT, e.getMessage());
        problem.setTitle("Não foi possível cadastrar o site");
        return problem;
    }

    @ExceptionHandler(VerificationFailedException.class)
    ProblemDetail verificationFailed(VerificationFailedException e) {
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(HttpStatus.UNPROCESSABLE_CONTENT, e.getMessage());
        problem.setTitle("Verificação não concluída");
        problem.setProperty("reason", e.outcome().name());
        return problem;
    }

    @ExceptionHandler(ActiveScanNotAllowedException.class)
    ProblemDetail activeNotAllowed(ActiveScanNotAllowedException e) {
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(HttpStatus.FORBIDDEN, e.getMessage());
        problem.setTitle("Scan ativo não permitido");
        problem.setProperty("reason", e.reason().name());
        return problem;
    }

    @ExceptionHandler(AuthenticatedScanNotAllowedException.class)
    ProblemDetail authenticatedNotAllowed(AuthenticatedScanNotAllowedException e) {
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(HttpStatus.UNPROCESSABLE_CONTENT, e.getMessage());
        problem.setTitle("Scan autenticado não permitido");
        problem.setProperty("reason", e.reason().name());
        return problem;
    }

    @ExceptionHandler(TooManyStreamsException.class)
    ProblemDetail tooManyStreams(TooManyStreamsException e) {
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(HttpStatus.SERVICE_UNAVAILABLE, e.getMessage());
        problem.setTitle("Acompanhamento indisponível");
        return problem;
    }

    @ExceptionHandler(ReportNotReadyException.class)
    ProblemDetail reportNotReady(ReportNotReadyException e) {
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(HttpStatus.CONFLICT, e.getMessage());
        problem.setTitle("Relatório indisponível");
        return problem;
    }

    @ExceptionHandler(ScanNotFoundException.class)
    ProblemDetail notFound(ScanNotFoundException e) {
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(HttpStatus.NOT_FOUND, e.getMessage());
        problem.setTitle("Não encontrado");
        return problem;
    }

    @Override
    protected ResponseEntity<Object> handleMethodArgumentNotValid(
            MethodArgumentNotValidException ex, HttpHeaders headers, HttpStatusCode status, WebRequest request) {
        Map<String, String> errors = ex.getBindingResult().getFieldErrors().stream()
                .collect(Collectors.toMap(
                        fe -> fe.getField(), fe -> String.valueOf(fe.getDefaultMessage()), (a, b) -> a));
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(HttpStatus.BAD_REQUEST, "Dados inválidos.");
        problem.setTitle("Requisição inválida");
        problem.setProperty("errors", errors);
        return ResponseEntity.badRequest().body(problem);
    }

    @Override
    protected ResponseEntity<Object> createResponseEntity(
            Object body, HttpHeaders headers, HttpStatusCode statusCode, WebRequest request) {
        // Spring's default bodies are in English: replace title/detail with pt-BR.
        if (body instanceof ProblemDetail problem && problem.getProperties() == null) {
            problem.setTitle(statusCode.is4xxClientError() ? "Requisição inválida" : "Erro interno");
            problem.setDetail(statusCode.is4xxClientError()
                    ? "Não foi possível processar a requisição."
                    : "Ocorreu um erro inesperado.");
        }
        return super.createResponseEntity(body, headers, statusCode, request);
    }
}
