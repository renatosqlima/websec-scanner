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
import com.websecscanner.i18n.I18n;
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

/** API errors as RFC 9457 ProblemDetail, in the request language (English or pt-BR). */
@RestControllerAdvice
public class ApiExceptionHandler extends ResponseEntityExceptionHandler {

    private final I18n i18n;

    public ApiExceptionHandler(I18n i18n) {
        this.i18n = i18n;
    }

    private ProblemDetail problem(HttpStatus status, String titleKey, String detailKey, Object... args) {
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(status, i18n.get(detailKey, args));
        problem.setTitle(i18n.get(titleKey));
        return problem;
    }

    @ExceptionHandler(TargetRejectedException.class)
    ProblemDetail targetRejected(TargetRejectedException e) {
        ProblemDetail problem = problem(HttpStatus.UNPROCESSABLE_CONTENT, "title.targetRejected",
                "error.target." + e.reason().name());
        problem.setProperty("reason", e.reason().name());
        return problem;
    }

    @ExceptionHandler(RateLimitedException.class)
    ResponseEntity<ProblemDetail> rateLimited(RateLimitedException e) {
        ProblemDetail problem = problem(HttpStatus.TOO_MANY_REQUESTS, "title.rateLimited", "error.rateLimited");
        problem.setProperty("retryAfterSeconds", e.retryAfter().toSeconds());
        return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                .header(HttpHeaders.RETRY_AFTER, String.valueOf(e.retryAfter().toSeconds()))
                .body(problem);
    }

    @ExceptionHandler(TurnstileFailedException.class)
    ProblemDetail turnstileFailed(TurnstileFailedException e) {
        ProblemDetail problem = problem(HttpStatus.BAD_REQUEST, "title.turnstileFailed", "error.turnstile.failed");
        problem.setProperty("reason", "TURNSTILE_FAILED");
        return problem;
    }

    @ExceptionHandler(TurnstileUnavailableException.class)
    ProblemDetail turnstileUnavailable(TurnstileUnavailableException e) {
        ProblemDetail problem = problem(HttpStatus.SERVICE_UNAVAILABLE, "title.turnstileUnavailable", "error.turnstile.unavailable");
        return problem;
    }

    @ExceptionHandler(TargetNotFoundException.class)
    ProblemDetail targetNotFound(TargetNotFoundException e) {
        ProblemDetail problem = problem(HttpStatus.NOT_FOUND, "title.notFound", "error.notFound.target");
        return problem;
    }

    @ExceptionHandler(TargetConflictException.class)
    ProblemDetail targetConflict(TargetConflictException e) {
        ProblemDetail problem = problem(HttpStatus.CONFLICT, "title.targetConflict", e.messageKey(), e.messageArgs());
        return problem;
    }

    @ExceptionHandler(VerificationFailedException.class)
    ProblemDetail verificationFailed(VerificationFailedException e) {
        ProblemDetail problem = problem(HttpStatus.UNPROCESSABLE_CONTENT, "title.verificationFailed",
                "error.verification." + e.outcome().name());
        problem.setProperty("reason", e.outcome().name());
        return problem;
    }

    @ExceptionHandler(ActiveScanNotAllowedException.class)
    ProblemDetail activeNotAllowed(ActiveScanNotAllowedException e) {
        ProblemDetail problem = problem(HttpStatus.FORBIDDEN, "title.activeNotAllowed", "error.active." + e.reason().name());
        problem.setProperty("reason", e.reason().name());
        return problem;
    }

    @ExceptionHandler(AuthenticatedScanNotAllowedException.class)
    ProblemDetail authenticatedNotAllowed(AuthenticatedScanNotAllowedException e) {
        ProblemDetail problem = problem(HttpStatus.UNPROCESSABLE_CONTENT, "title.authNotAllowed",
                "error.authScan." + e.reason().name());
        problem.setProperty("reason", e.reason().name());
        return problem;
    }

    @ExceptionHandler(TooManyStreamsException.class)
    ProblemDetail tooManyStreams(TooManyStreamsException e) {
        ProblemDetail problem = problem(HttpStatus.SERVICE_UNAVAILABLE, "title.streams", "error.streams");
        return problem;
    }

    @ExceptionHandler(ReportNotReadyException.class)
    ProblemDetail reportNotReady(ReportNotReadyException e) {
        ProblemDetail problem = problem(HttpStatus.CONFLICT, "title.reportNotReady", "error.reportNotReady");
        return problem;
    }

    @ExceptionHandler(ScanNotFoundException.class)
    ProblemDetail notFound(ScanNotFoundException e) {
        ProblemDetail problem = problem(HttpStatus.NOT_FOUND, "title.notFound", "error.notFound.scan");
        return problem;
    }

    @Override
    protected ResponseEntity<Object> handleMethodArgumentNotValid(
            MethodArgumentNotValidException ex, HttpHeaders headers, HttpStatusCode status, WebRequest request) {
        Map<String, String> errors = ex.getBindingResult().getFieldErrors().stream()
                .collect(Collectors.toMap(
                        fe -> fe.getField(), fe -> String.valueOf(fe.getDefaultMessage()), (a, b) -> a));
        ProblemDetail problem = problem(HttpStatus.BAD_REQUEST, "title.badRequest", "error.invalidData");
        problem.setProperty("errors", errors);
        return ResponseEntity.badRequest().body(problem);
    }

    @Override
    protected ResponseEntity<Object> createResponseEntity(
            Object body, HttpHeaders headers, HttpStatusCode statusCode, WebRequest request) {
        // Spring's default bodies: same generic texts in the request language, no internals.
        if (body instanceof ProblemDetail problem && problem.getProperties() == null) {
            boolean client = statusCode.is4xxClientError();
            problem.setTitle(i18n.get(client ? "title.badRequest" : "title.internal"));
            problem.setDetail(i18n.get(client ? "error.badRequest" : "error.internal"));
        }
        return super.createResponseEntity(body, headers, statusCode, request);
    }
}
