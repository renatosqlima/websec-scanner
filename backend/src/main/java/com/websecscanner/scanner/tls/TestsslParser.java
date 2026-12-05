package com.websecscanner.scanner.tls;

import com.websecscanner.finding.Severity;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScannerException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Turns the flat JSON of testssl.sh ({@code --jsonfile}) into findings. Our own rules decide the
 * severity; testssl's severity field is not used, because it changes between versions (for example
 * "TLS1_1 not offered" can come as CRITICAL when the server downgrades).
 */
public final class TestsslParser {

    public static final String SSL_PROTOCOL = "tls.ssl-protocol-enabled";
    public static final String LEGACY_TLS = "tls.legacy-tls-enabled";
    public static final String TLS13_MISSING = "tls.tls13-not-offered";
    public static final String WEAK_CIPHERS = "tls.weak-ciphers";
    public static final String TRIPLE_DES = "tls.3des-ciphers";
    public static final String OBSOLETE_CIPHERS = "tls.obsolete-ciphers";
    public static final String NO_FORWARD_SECRECY = "tls.no-forward-secrecy";
    public static final String CERT_EXPIRED = "tls.cert-expired";
    public static final String CERT_EXPIRING = "tls.cert-expiring-soon";
    public static final String CERT_UNTRUSTED = "tls.cert-untrusted";
    public static final String CERT_HOSTNAME = "tls.cert-hostname-mismatch";
    public static final String CERT_WEAK_SIGNATURE = "tls.cert-weak-signature";
    public static final String CERT_WEAK_KEY = "tls.cert-weak-key";

    public static final Set<String> CHECK_IDS = Set.of(SSL_PROTOCOL, LEGACY_TLS, TLS13_MISSING, WEAK_CIPHERS,
            TRIPLE_DES, OBSOLETE_CIPHERS, NO_FORWARD_SECRECY, CERT_EXPIRED, CERT_EXPIRING, CERT_UNTRUSTED,
            CERT_HOSTNAME, CERT_WEAK_SIGNATURE, CERT_WEAK_KEY);

    static final int EXPIRING_SOON_DAYS = 30;
    private static final JsonMapper MAPPER = JsonMapper.builder().build();
    private static final Pattern SUFFIX = Pattern.compile("\\s*<[^>]*>");
    private static final Pattern LEADING_DAYS = Pattern.compile("^\\s*(-?\\d+)\\s*(>=|<)");
    private static final Pattern KEY_SIZE = Pattern.compile("(?i)^(RSA|DSA|EC|ECDSA)\\D*(\\d+)\\s*bits");
    private static final Map<String, String> PROTOCOL_NAMES = Map.of(
            "SSLv2", "SSLv2", "SSLv3", "SSLv3", "TLS1", "TLS 1.0", "TLS1_1", "TLS 1.1",
            "TLS1_2", "TLS 1.2", "TLS1_3", "TLS 1.3");

    private TestsslParser() {
    }

    public static List<ModuleFinding> parse(String json) throws ScannerException {
        Map<String, List<String>> byId = read(json);
        // A FATAL scanProblem means testssl gave up midway: partial results would under-report.
        if (byId.containsKey("scanProblem")) {
            throw new ScannerException("testssl.sh gave up: " + byId.get("scanProblem").getFirst());
        }
        if (!byId.containsKey("TLS1_2") && !byId.containsKey("TLS1_3")) {
            throw new ScannerException("testssl.sh output has no protocol results");
        }

        List<ModuleFinding> findings = new ArrayList<>();
        checkProtocols(byId, findings);
        checkCiphers(byId, findings);
        checkCertificate(byId, findings);
        return findings;
    }

    /** Groups findings by id, without the "&lt;hostCert#1&gt;" suffixes. */
    private static Map<String, List<String>> read(String json) throws ScannerException {
        JsonNode root;
        try {
            root = MAPPER.readTree(json);
        } catch (JacksonException e) {
            throw new ScannerException("Invalid testssl.sh JSON", e);
        }
        if (root == null || !root.isArray()) {
            throw new ScannerException("Unexpected testssl.sh JSON");
        }
        Map<String, List<String>> byId = new LinkedHashMap<>();
        for (JsonNode node : root) {
            String id = SUFFIX.matcher(node.path("id").asString("")).replaceAll("").trim();
            String finding = node.path("finding").asString("").trim();
            String severity = node.path("severity").asString("");
            if (id.equals("scanProblem") && !severity.equals("FATAL")) {
                continue;
            }
            if (!id.isEmpty()) {
                byId.computeIfAbsent(id, k -> new ArrayList<>()).add(finding);
            }
        }
        return byId;
    }

    private static boolean offered(Map<String, List<String>> byId, String id) {
        return byId.getOrDefault(id, List.of()).stream()
                .anyMatch(f -> f.toLowerCase().startsWith("offered"));
    }

    private static void checkProtocols(Map<String, List<String>> byId, List<ModuleFinding> findings) {
        List<String> ssl = offeredProtocols(byId, "SSLv2", "SSLv3");
        if (!ssl.isEmpty()) {
            findings.add(ModuleFinding.of(SSL_PROTOCOL, Severity.HIGH, Map.of("protocols", ssl)));
        }
        List<String> legacy = offeredProtocols(byId, "TLS1", "TLS1_1");
        if (!legacy.isEmpty()) {
            findings.add(ModuleFinding.of(LEGACY_TLS, Severity.MEDIUM, Map.of("protocols", legacy)));
        }
        if (byId.containsKey("TLS1_3") && !offered(byId, "TLS1_3")) {
            findings.add(ModuleFinding.of(TLS13_MISSING, Severity.INFO,
                    Map.of("protocols", offeredProtocols(byId, "SSLv2", "SSLv3", "TLS1", "TLS1_1", "TLS1_2"))));
        }
    }

    private static List<String> offeredProtocols(Map<String, List<String>> byId, String... ids) {
        List<String> result = new ArrayList<>();
        for (String id : ids) {
            if (offered(byId, id)) {
                result.add(PROTOCOL_NAMES.get(id));
            }
        }
        return result;
    }

    private static void checkCiphers(Map<String, List<String>> byId, List<ModuleFinding> findings) {
        List<String> weak = new ArrayList<>();
        for (String category : List.of("NULL", "aNULL", "EXPORT", "LOW")) {
            if (offered(byId, "cipherlist_" + category)) {
                weak.add(category);
            }
        }
        if (!weak.isEmpty()) {
            findings.add(ModuleFinding.of(WEAK_CIPHERS, Severity.HIGH, Map.of("categories", weak)));
        }
        if (offered(byId, "cipherlist_3DES_IDEA")) {
            findings.add(ModuleFinding.of(TRIPLE_DES, Severity.MEDIUM, Map.of("categories", List.of("3DES_IDEA"))));
        }
        if (offered(byId, "cipherlist_OBSOLETED")) {
            findings.add(ModuleFinding.of(OBSOLETE_CIPHERS, Severity.LOW, Map.of("categories", List.of("OBSOLETED"))));
        }
        if (byId.containsKey("cipherlist_STRONG_FS") && !offered(byId, "cipherlist_STRONG_FS")) {
            findings.add(ModuleFinding.of(NO_FORWARD_SECRECY, Severity.MEDIUM, Map.of()));
        }
    }

    private static void checkCertificate(Map<String, List<String>> byId, List<ModuleFinding> findings) {
        List<String> notAfter = byId.getOrDefault("cert_notAfter", List.of());
        boolean expired = byId.getOrDefault("cert_expirationStatus", List.of()).stream()
                .anyMatch(f -> f.equalsIgnoreCase("expired"));
        if (expired) {
            findings.add(ModuleFinding.of(CERT_EXPIRED, Severity.HIGH, evidence("notAfter", notAfter)));
        } else {
            byId.getOrDefault("cert_expirationStatus", List.of()).stream()
                    .map(LEADING_DAYS::matcher)
                    .filter(Matcher::find)
                    .mapToInt(m -> Integer.parseInt(m.group(1)))
                    .filter(days -> days < EXPIRING_SOON_DAYS)
                    .min()
                    .ifPresent(days -> findings.add(ModuleFinding.of(CERT_EXPIRING, Severity.LOW,
                            Map.of("daysLeft", days, "notAfter", notAfter.isEmpty() ? "" : notAfter.getFirst()))));
        }

        byId.getOrDefault("cert_chain_of_trust", List.of()).stream()
                .filter(f -> f.toLowerCase().startsWith("failed"))
                .filter(f -> !f.toLowerCase().contains("expired")) // reported as tls.cert-expired
                .findFirst()
                .ifPresent(f -> findings.add(ModuleFinding.of(CERT_UNTRUSTED, Severity.HIGH, Map.of("reason", f))));

        byId.getOrDefault("cert_trust", List.of()).stream()
                .filter(f -> f.toLowerCase().contains("does not match"))
                .findFirst()
                .ifPresent(f -> findings.add(ModuleFinding.of(CERT_HOSTNAME, Severity.HIGH, Map.of("detail", f))));

        byId.getOrDefault("cert_signatureAlgorithm", List.of()).stream()
                .filter(f -> f.toUpperCase().contains("SHA1") || f.toUpperCase().contains("MD5"))
                .findFirst()
                .ifPresent(f -> findings.add(ModuleFinding.of(CERT_WEAK_SIGNATURE, Severity.MEDIUM,
                        Map.of("algorithm", f))));

        byId.getOrDefault("cert_keySize", List.of()).stream()
                .filter(TestsslParser::isWeakKey)
                .findFirst()
                .ifPresent(f -> findings.add(ModuleFinding.of(CERT_WEAK_KEY, Severity.MEDIUM, Map.of("key", f))));
    }

    static boolean isWeakKey(String keySize) {
        Matcher m = KEY_SIZE.matcher(keySize.trim());
        if (!m.find()) {
            return false;
        }
        int bits = Integer.parseInt(m.group(2));
        String type = m.group(1).toUpperCase();
        return type.startsWith("EC") ? bits < 224 : bits < 2048;
    }

    private static Map<String, Object> evidence(String key, List<String> values) {
        return values.isEmpty() ? Map.of() : Map.of(key, values.getFirst());
    }
}
