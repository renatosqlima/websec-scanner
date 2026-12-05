package com.websecscanner.config;

import com.websecscanner.scan.ActiveScanNotAllowedException;
import com.websecscanner.scan.ScanNotFoundException;
import com.websecscanner.security.TargetRejectedException;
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

    @ExceptionHandler(ActiveScanNotAllowedException.class)
    ProblemDetail activeNotAllowed(ActiveScanNotAllowedException e) {
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(HttpStatus.FORBIDDEN, e.getMessage());
        problem.setTitle("Scan ativo não permitido");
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
