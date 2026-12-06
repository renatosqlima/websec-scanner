package com.websecscanner.target;

import com.websecscanner.scanner.ScannerException;
import com.websecscanner.scanner.email.TxtLookup;
import com.websecscanner.security.GuardedHttpClient;
import com.websecscanner.security.GuardedResponse;
import com.websecscanner.security.TargetGuard;
import com.websecscanner.security.TargetRejectedException;
import com.websecscanner.security.ValidatedTarget;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import org.springframework.stereotype.Component;

/**
 * Checks the proof of ownership of an exact host: a TXT record at {@code _websec-verify.<host>}
 * with {@code websec-verify=<token>}, or {@code https://<host>/.well-known/websec-verify.txt}
 * containing the token. Used by the API (verify button) and by the worker before active scans.
 */
@Component
public class DomainVerifier {

    public static final String DNS_PREFIX = "_websec-verify.";
    public static final String DNS_VALUE_PREFIX = "websec-verify=";
    public static final String FILE_PATH = "/.well-known/websec-verify.txt";
    static final int MAX_FILE_BYTES = 1024;

    public enum Outcome {
        VERIFIED("Domínio verificado."),
        DNS_RECORD_NOT_FOUND("Não encontramos o registro TXT com o token. A propagação do DNS pode levar alguns minutos."),
        FILE_NOT_FOUND("Não encontramos o arquivo de verificação em HTTPS."),
        FILE_WRONG_CONTENT("O arquivo existe, mas não contém o token esperado."),
        FILE_REDIRECTED_AWAY("O endereço do arquivo redireciona para outro host. Ele precisa ser servido pelo próprio host."),
        UNREACHABLE("Não foi possível acessar o site para checar o arquivo.");

        private final String message;

        Outcome(String message) {
            this.message = message;
        }

        public String message() {
            return message;
        }
    }

    private final TxtLookup dns;
    private final TargetGuard guard;
    private final GuardedHttpClient http;

    public DomainVerifier(TxtLookup dns, TargetGuard guard, GuardedHttpClient http) {
        this.dns = dns;
        this.guard = guard;
        this.http = http;
    }

    public Outcome verify(String host, String token, VerificationMethod method) {
        return method == VerificationMethod.DNS_TXT ? checkDns(host, token) : checkFile(host, token);
    }

    Outcome checkDns(String host, String token) {
        try {
            String expected = DNS_VALUE_PREFIX + token;
            boolean found = dns.txt(DNS_PREFIX + host).stream().map(String::trim).anyMatch(expected::equals);
            return found ? Outcome.VERIFIED : Outcome.DNS_RECORD_NOT_FOUND;
        } catch (ScannerException e) {
            return Outcome.DNS_RECORD_NOT_FOUND;
        }
    }

    Outcome checkFile(String host, String token) {
        GuardedResponse response;
        try {
            ValidatedTarget target = guard.validate("https://" + host + FILE_PATH);
            response = http.get(target);
        } catch (TargetRejectedException | IOException e) {
            return Outcome.UNREACHABLE;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Outcome.UNREACHABLE;
        }
        // Same-host redirects (e.g. a trailing slash) are fine; another host would prove nothing.
        ValidatedTarget end = response.target();
        if (!end.host().equals(host) || !"https".equals(end.uri().getScheme())) {
            return Outcome.FILE_REDIRECTED_AWAY;
        }
        if (response.statusCode() != 200) {
            return Outcome.FILE_NOT_FOUND;
        }
        return fileContains(response.body(), token) ? Outcome.VERIFIED : Outcome.FILE_WRONG_CONTENT;
    }

    static boolean fileContains(byte[] body, String token) {
        String text = new String(Arrays.copyOf(body, Math.min(body.length, MAX_FILE_BYTES)), StandardCharsets.UTF_8);
        return text.lines().map(String::trim).anyMatch(token::equals);
    }
}
