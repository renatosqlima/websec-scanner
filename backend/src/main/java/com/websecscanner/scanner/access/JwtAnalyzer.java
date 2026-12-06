package com.websecscanner.scanner.access;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Offline checks on the JWT a test account got at login: unsigned tokens, HMAC secrets from a list
 * of common ones, no or very long expiry and sensitive data in the claims. Also builds the unsigned
 * copy of a token that the module sends once to see whether the site accepts it. Nothing here
 * touches the network.
 */
public final class JwtAnalyzer {

    public static final String UNSIGNED = "jwt.unsigned";
    public static final String NONE_ACCEPTED = "jwt.none-accepted";
    public static final String WEAK_SECRET = "jwt.weak-secret";
    public static final String LONG_LIVED = "jwt.long-lived";
    public static final String SENSITIVE_CLAIMS = "jwt.sensitive-claims";

    /** Longer than this, a stolen token stays useful for too long. */
    static final Duration MAX_LIFETIME = Duration.ofDays(7);

    static final Pattern JWT = Pattern.compile("eyJ[A-Za-z0-9_-]{5,}\\.eyJ[A-Za-z0-9_-]{5,}\\.[A-Za-z0-9_-]*");
    private static final Set<String> SENSITIVE = Set.of("password", "passwd", "pwd", "senha", "passwordhash",
            "hash", "secret", "totpsecret", "otpsecret", "mfasecret", "apikey", "api_key", "privatekey",
            "creditcard", "cardnumber", "cvv", "ssn", "cpf");
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final List<String> COMMON_SECRETS = loadSecrets();

    private JwtAnalyzer() {
    }

    /** A decoded token: header and payload as JSON, the signature as sent. */
    public record Jwt(String raw, JsonNode header, JsonNode payload, String signedPart, String signature) {

        public String alg() {
            return header.path("alg").asString("");
        }
    }

    /** A problem found offline: the checkId and evidence without any secret value. */
    public record Issue(String checkId, Map<String, Object> evidence) {
    }

    /** The first JWT in any of these values (an Authorization header or a Cookie header). */
    public static Optional<Jwt> find(Iterable<String> values) {
        for (String value : values) {
            Matcher m = JWT.matcher(value);
            while (m.find()) {
                Optional<Jwt> jwt = parse(m.group());
                if (jwt.isPresent()) {
                    return jwt;
                }
            }
        }
        return Optional.empty();
    }

    static Optional<Jwt> parse(String raw) {
        String[] parts = raw.split("\\.", -1);
        if (parts.length != 3) {
            return Optional.empty();
        }
        try {
            JsonNode header = JSON.readTree(decode(parts[0]));
            JsonNode payload = JSON.readTree(decode(parts[1]));
            if (!header.isObject() || !payload.isObject() || !header.has("alg")) {
                return Optional.empty();
            }
            return Optional.of(new Jwt(raw, header, payload, parts[0] + "." + parts[1], parts[2]));
        } catch (RuntimeException e) {
            return Optional.empty();
        }
    }

    /** Everything that can be said about the token without sending it anywhere. */
    public static List<Issue> inspect(Jwt jwt) {
        List<Issue> issues = new ArrayList<>();
        String alg = jwt.alg();
        if (alg.equalsIgnoreCase("none") || jwt.signature().isEmpty()) {
            issues.add(new Issue(UNSIGNED, Map.of("alg", alg)));
        }
        if (alg.toUpperCase(Locale.ROOT).startsWith("HS")) {
            weakSecret(jwt).ifPresent(secret -> issues.add(new Issue(WEAK_SECRET, Map.of(
                    "alg", alg,
                    "secretLength", secret.length(),
                    // Enough for the owner to recognize it, never the whole value.
                    "secretHint", secret.length() <= 2 ? "**" : secret.substring(0, 2) + "…"))));
        }
        lifetime(jwt.payload()).ifPresent(issue -> issues.add(issue));
        List<String> sensitive = sensitiveClaims(jwt.payload());
        if (!sensitive.isEmpty()) {
            issues.add(new Issue(SENSITIVE_CLAIMS, Map.of("claims", sensitive)));
        }
        return issues;
    }

    /** The same claims with {@code alg: none} and no signature; sites that accept it check nothing. */
    public static String unsignedCopy(Jwt jwt) {
        String header = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"alg\":\"none\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8));
        return header + "." + jwt.signedPart().substring(jwt.signedPart().indexOf('.') + 1) + ".";
    }

    static Optional<String> weakSecret(Jwt jwt) {
        String mac = switch (jwt.alg().toUpperCase(Locale.ROOT)) {
            case "HS256" -> "HmacSHA256";
            case "HS384" -> "HmacSHA384";
            case "HS512" -> "HmacSHA512";
            default -> null;
        };
        if (mac == null) {
            return Optional.empty();
        }
        byte[] expected;
        try {
            expected = Base64.getUrlDecoder().decode(jwt.signature());
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
        byte[] data = jwt.signedPart().getBytes(StandardCharsets.US_ASCII);
        try {
            Mac hmac = Mac.getInstance(mac);
            for (String secret : COMMON_SECRETS) {
                hmac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), mac));
                if (MessageDigest.isEqual(hmac.doFinal(data), expected)) {
                    return Optional.of(secret);
                }
            }
        } catch (GeneralSecurityException e) {
            return Optional.empty();
        }
        return Optional.empty();
    }

    private static Optional<Issue> lifetime(JsonNode payload) {
        JsonNode exp = payload.get("exp");
        if (exp == null || !exp.isNumber()) {
            return Optional.of(new Issue(LONG_LIVED, Map.of("expires", false)));
        }
        JsonNode iat = payload.get("iat");
        if (iat != null && iat.isNumber()) {
            long seconds = exp.asLong() - iat.asLong();
            if (seconds > MAX_LIFETIME.toSeconds()) {
                return Optional.of(new Issue(LONG_LIVED, Map.of("expires", true, "lifetimeHours", seconds / 3600)));
            }
        }
        return Optional.empty();
    }

    /** Names (dotted paths) of claims that hold secrets or personal data; never their values. */
    static List<String> sensitiveClaims(JsonNode payload) {
        List<String> found = new ArrayList<>();
        collect(payload, "", found, 0);
        return found;
    }

    private static void collect(JsonNode node, String prefix, List<String> found, int depth) {
        if (depth > 3 || !node.isObject()) {
            return;
        }
        Iterator<Map.Entry<String, JsonNode>> fields = node.properties().iterator();
        while (fields.hasNext() && found.size() < 10) {
            Map.Entry<String, JsonNode> field = fields.next();
            String path = prefix.isEmpty() ? field.getKey() : prefix + "." + field.getKey();
            String key = field.getKey().toLowerCase(Locale.ROOT).replace("_", "").replace("-", "");
            JsonNode value = field.getValue();
            boolean hasValue = !value.isNull() && !(value.isString() && value.asString().isEmpty());
            if (SENSITIVE.contains(key) && hasValue) {
                found.add(path);
            } else {
                collect(value, path, found, depth + 1);
            }
        }
    }

    static boolean findingsContain(List<com.websecscanner.scanner.ModuleFinding> findings, String checkId) {
        return findings.stream().anyMatch(f -> f.checkId().equals(checkId));
    }

    private static byte[] decode(String part) {
        return Base64.getUrlDecoder().decode(part);
    }

    private static List<String> loadSecrets() {
        try (InputStream in = JwtAnalyzer.class.getResourceAsStream("/jwt/common-secrets.txt")) {
            if (in == null) {
                throw new IllegalStateException("jwt/common-secrets.txt is missing");
            }
            return new String(in.readAllBytes(), StandardCharsets.UTF_8).lines()
                    .filter(line -> !line.isBlank() && !line.startsWith("#"))
                    .toList();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
