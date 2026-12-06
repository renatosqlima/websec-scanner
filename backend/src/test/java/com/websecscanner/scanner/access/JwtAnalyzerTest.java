package com.websecscanner.scanner.access;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.Test;

class JwtAnalyzerTest {

    static String b64(String json) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }

    /** An HS256 token signed with {@code secret}. */
    static String hs256(String payload, String secret) throws Exception {
        String signed = b64("{\"alg\":\"HS256\",\"typ\":\"JWT\"}") + "." + b64(payload);
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        return signed + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(
                mac.doFinal(signed.getBytes(StandardCharsets.US_ASCII)));
    }

    private static List<String> checks(String token) {
        return JwtAnalyzer.inspect(JwtAnalyzer.parse(token).orElseThrow()).stream()
                .map(JwtAnalyzer.Issue::checkId).toList();
    }

    @Test
    void secretFromTheCommonListIsFound() throws Exception {
        String token = hs256("{\"sub\":\"1\",\"iat\":1700000000,\"exp\":1700003600}", "your-256-bit-secret");

        var issues = JwtAnalyzer.inspect(JwtAnalyzer.parse(token).orElseThrow());

        assertThat(issues).extracting(JwtAnalyzer.Issue::checkId).containsExactly(JwtAnalyzer.WEAK_SECRET);
        assertThat(issues.getFirst().evidence()).containsEntry("secretLength", 19).containsEntry("secretHint", "yo…")
                .doesNotContainValue("your-256-bit-secret");
    }

    @Test
    void wellBuiltTokenHasNoIssues() throws Exception {
        assertThat(checks(hs256("{\"sub\":\"1\",\"role\":\"user\",\"iat\":1700000000,\"exp\":1700003600}",
                "kq8Zt3rVb1Wm9xYc2Lp7Hd5Nf0Gs4Ja6"))).isEmpty();
    }

    @Test
    void unsignedLongLivedAndSensitive() {
        String token = b64("{\"alg\":\"none\"}") + "." + b64("""
                {"data":{"id":1,"email":"a@exemplo.com","password":"0192023a7bbd73250516f069df18b500",
                 "totpSecret":"","role":"admin"},"iat":1700000000}""") + ".";

        assertThat(checks(token)).containsExactly(JwtAnalyzer.UNSIGNED, JwtAnalyzer.LONG_LIVED,
                JwtAnalyzer.SENSITIVE_CLAIMS);
        assertThat(JwtAnalyzer.sensitiveClaims(JwtAnalyzer.parse(token).orElseThrow().payload()))
                .containsExactly("data.password"); // an empty totpSecret holds nothing
    }

    @Test
    void lifetimeOverSevenDaysIsLong() throws Exception {
        String token = hs256("{\"sub\":\"1\",\"iat\":1700000000,\"exp\":1700000000" + "}", "kq8Zt3rVb1Wm9xYc2Lp7Hd5Nf0Gs4Ja6")
                .replace(b64("{\"sub\":\"1\",\"iat\":1700000000,\"exp\":1700000000}"),
                        b64("{\"sub\":\"1\",\"iat\":1700000000,\"exp\":1701000000}"));
        assertThat(checks(token)).containsExactly(JwtAnalyzer.LONG_LIVED);
    }

    @Test
    void findsTheTokenInHeadersAndBuildsTheUnsignedCopy() throws Exception {
        String token = hs256("{\"sub\":\"42\"}", "kq8Zt3rVb1Wm9xYc2Lp7Hd5Nf0Gs4Ja6");

        var jwt = JwtAnalyzer.find(List.of("sid=abc; token=" + token + "; theme=dark")).orElseThrow();
        String forged = JwtAnalyzer.unsignedCopy(jwt);

        assertThat(jwt.raw()).isEqualTo(token);
        assertThat(forged).endsWith(".").startsWith(b64("{\"alg\":\"none\",\"typ\":\"JWT\"}") + ".");
        assertThat(forged.split("\\.")[1]).isEqualTo(b64("{\"sub\":\"42\"}"));
        assertThat(JwtAnalyzer.find(List.of("Bearer tok-alice", "eyJnot.a.jwt"))).isEmpty();
    }
}
