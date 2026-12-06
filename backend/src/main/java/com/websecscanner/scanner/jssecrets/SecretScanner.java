package com.websecscanner.scanner.jssecrets;

import com.websecscanner.finding.Severity;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Finds credentials in JavaScript and HTML by their published formats. Only formats with a
 * distinctive prefix or structure are used, so a random string never looks like a key. The value
 * found is never returned whole: callers get a masked form and a hash for deduplication.
 */
public final class SecretScanner {

    public static final String SERVER_SECRET = "js-secrets.server-secret";
    public static final String WEBHOOK = "js-secrets.webhook-url";
    public static final String GOOGLE_API_KEY = "js-secrets.google-api-key";

    /** A kind of credential: the checkId it becomes, a pt-BR name and its format. */
    record Kind(String checkId, Severity severity, String label, Pattern pattern) {
    }

    // JS strings often carry PEM line breaks as "\n": the body allows them.
    static final List<Kind> KINDS = List.of(
            kind(SERVER_SECRET, Severity.CRITICAL, "Chave privada (PEM)",
                    "-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"
                            + "(?:\\s|\\\\n|\\\\r)*[A-Za-z0-9+/=]{40}"),
            kind(SERVER_SECRET, Severity.CRITICAL, "Chave de acesso da AWS", "\\b(?:AKIA|ASIA)[0-9A-Z]{16}\\b"),
            kind(SERVER_SECRET, Severity.CRITICAL, "Chave secreta do Stripe", "\\b[rs]k_live_[0-9A-Za-z]{20,99}\\b"),
            kind(SERVER_SECRET, Severity.CRITICAL, "Token do GitHub",
                    "\\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})\\b"),
            kind(SERVER_SECRET, Severity.CRITICAL, "Token do GitLab", "\\bglpat-[0-9A-Za-z_-]{20}\\b"),
            kind(SERVER_SECRET, Severity.CRITICAL, "Token do Slack", "\\bxox[abprs]-[0-9A-Za-z-]{10,100}\\b"),
            kind(SERVER_SECRET, Severity.CRITICAL, "Chave da SendGrid", "\\bSG\\.[0-9A-Za-z_-]{22}\\.[0-9A-Za-z_-]{43}\\b"),
            kind(SERVER_SECRET, Severity.CRITICAL, "Chave da OpenAI",
                    "\\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,200}T3BlbkFJ[A-Za-z0-9_-]{20,200}\\b"),
            kind(SERVER_SECRET, Severity.CRITICAL, "Chave da Anthropic", "\\bsk-ant-(?:api|admin)\\d{2}-[A-Za-z0-9_-]{80,120}\\b"),
            kind(SERVER_SECRET, Severity.CRITICAL, "Token do npm", "\\bnpm_[A-Za-z0-9]{36}\\b"),
            kind(WEBHOOK, Severity.MEDIUM, "Webhook do Slack",
                    "https://hooks\\.slack\\.com/services/T[A-Z0-9]{6,12}/B[A-Z0-9]{6,12}/[A-Za-z0-9]{20,30}"),
            kind(WEBHOOK, Severity.MEDIUM, "Webhook do Discord",
                    "https://(?:ptb\\.|canary\\.)?discord(?:app)?\\.com/api/webhooks/\\d{15,20}/[A-Za-z0-9_-]{60,70}"),
            kind(GOOGLE_API_KEY, Severity.LOW, "Chave de API do Google", "\\bAIza[0-9A-Za-z_-]{35}\\b"));

    /** Placeholders in docs and examples. */
    private static final Pattern PLACEHOLDER = Pattern.compile("example|sample|dummy|xxxxxx|your[_-]?", Pattern.CASE_INSENSITIVE);

    public record Match(String checkId, Severity severity, String label, String masked, String hash) {
    }

    private SecretScanner() {
    }

    private static Kind kind(String checkId, Severity severity, String label, String regex) {
        return new Kind(checkId, severity, label, Pattern.compile(regex));
    }

    /** Every credential in the text, in order, without duplicates. */
    public static List<Match> scan(String text) {
        java.util.Map<String, Match> found = new java.util.LinkedHashMap<>();
        for (Kind kind : KINDS) {
            Matcher m = kind.pattern().matcher(text);
            while (m.find()) {
                String value = m.group();
                if (PLACEHOLDER.matcher(value).find()) {
                    continue;
                }
                String hash = sha256(value);
                found.putIfAbsent(hash, new Match(kind.checkId(), kind.severity(), kind.label(), mask(value), hash));
            }
        }
        return List.copyOf(found.values());
    }

    /** Enough to recognize the key in the code, never enough to use it. */
    static String mask(String value) {
        if (value.startsWith("-----BEGIN")) {
            return value.substring(0, value.indexOf("-----", 5) + 5) + " …";
        }
        if (value.startsWith("https://")) {
            int cut = value.lastIndexOf('/');
            return value.substring(0, cut + 1) + "…";
        }
        int shown = Math.min(8, value.length() / 4);
        return value.substring(0, shown) + "…(" + value.length() + " caracteres)";
    }

    static String sha256(String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest).toLowerCase(Locale.ROOT);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
