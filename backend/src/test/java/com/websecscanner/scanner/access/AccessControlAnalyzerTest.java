package com.websecscanner.scanner.access;

import static org.assertj.core.api.Assertions.assertThat;

import com.websecscanner.scanner.access.AccessControlAnalyzer.Response;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class AccessControlAnalyzerTest {

    private static Response r(int status, String body) {
        return new Response(status, body.getBytes(StandardCharsets.UTF_8));
    }

    private static final String ORDER =
            "{\"id\":1,\"owner\":\"alice@exemplo.com\",\"items\":[\"livro\",\"caneca\"],\"total\":89.9}";

    @Test
    void sameContentForAnotherVisitorIsALeak() {
        var leak = AccessControlAnalyzer.compare(r(200, ORDER), r(200, ORDER));

        assertThat(leak).hasValueSatisfying(l -> {
            assertThat(l.similarity()).isEqualTo(1.0);
            assertThat(l.otherStatus()).isEqualTo(200);
            assertThat(l.ownerBytes()).isEqualTo(ORDER.length());
        });
    }

    @Test
    void nearlyTheSamePageStillCounts() {
        StringBuilder page = new StringBuilder("<html><body><h1>Pedido 1</h1><ul>");
        for (int i = 0; i < 40; i++) {
            page.append("<li>item-").append(i).append("</li>");
        }
        String asA = page + "<p>csrf abc123</p></ul></body></html>";
        String asB = page + "<p>csrf zzz999</p></ul></body></html>";

        assertThat(AccessControlAnalyzer.compare(r(200, asA), r(200, asB))).isPresent();
    }

    @Test
    void deniedOrDifferentPagesAreFine() {
        assertThat(AccessControlAnalyzer.compare(r(200, ORDER), r(401, ORDER))).isEmpty();
        assertThat(AccessControlAnalyzer.compare(r(200, ORDER), r(302, ""))).isEmpty();
        assertThat(AccessControlAnalyzer.compare(r(200, ORDER),
                r(200, "{\"id\":7,\"owner\":\"bob@exemplo.com\",\"items\":[\"mouse\"],\"total\":12.0}"))).isEmpty();
        assertThat(AccessControlAnalyzer.compare(r(200, ORDER), r(200, "<html>Faça login</html>"))).isEmpty();
    }

    @Test
    void pagesAccountACannotReadAreNotCompared() {
        assertThat(AccessControlAnalyzer.ownerCanRead(r(403, ORDER))).isFalse();
        assertThat(AccessControlAnalyzer.ownerCanRead(r(200, "{}"))).isFalse();
        assertThat(AccessControlAnalyzer.compare(r(200, "{}"), r(200, "{}"))).isEmpty();
    }
}
