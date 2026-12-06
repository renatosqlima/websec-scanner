package com.websecscanner.scanner.zap;

import static org.assertj.core.api.Assertions.assertThat;

import com.websecscanner.scan.ScanType;
import java.net.URI;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

class ZapModuleTest {

    @Test
    void scopeIsTheExactOrigin() {
        String origin = ZapAlertParser.origin(URI.create("https://loja.exemplo.com/carrinho?x=1"));
        assertThat(origin).isEqualTo("https://loja.exemplo.com");
        Pattern scope = Pattern.compile(ZapModule.scopeRegex(origin));

        assertThat(scope.matcher("https://loja.exemplo.com").matches()).isTrue();
        assertThat(scope.matcher("https://loja.exemplo.com/api/x?y=1").matches()).isTrue();
        assertThat(scope.matcher("https://loja.exemplo.com.evil.net/").matches()).isFalse();
        assertThat(scope.matcher("https://lojaXexemplo.com/").matches()).isFalse(); // dots are literal
        assertThat(scope.matcher("https://loja.exemplo.com:8443/").matches()).isFalse();
        assertThat(scope.matcher("http://loja.exemplo.com/").matches()).isFalse();
        assertThat(scope.matcher("https://outro.exemplo.com/?u=https://loja.exemplo.com").matches()).isFalse();
    }

    @Test
    void originKeepsNonDefaultPorts() {
        assertThat(ZapAlertParser.origin(URI.create("http://juice-shop:3000/#/"))).isEqualTo("http://juice-shop:3000");
        assertThat(ZapAlertParser.origin(URI.create("http://exemplo.com:80/"))).isEqualTo("http://exemplo.com");
    }

    @Test
    void conservativePolicy() {
        assertThat(ZapModule.DISABLED_RULES)
                .contains("30001", "30002", "40044", "20015", "40014", "40016", "40017", "40043", "90034");
        assertThat(new ZapModule(null, null, null, true, 100).supportedTypes()).containsExactly(ScanType.ACTIVE);
    }
}
