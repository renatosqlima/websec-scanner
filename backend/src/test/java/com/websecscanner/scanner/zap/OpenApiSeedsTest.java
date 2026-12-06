package com.websecscanner.scanner.zap;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

class OpenApiSeedsTest {

    private static final String ORIGIN = "https://loja.exemplo.com";
    private static final Pattern RISKY = Pattern.compile(ZapModule.riskyRegex(ORIGIN));

    private static byte[] fixture(String name) throws IOException {
        try (InputStream in = OpenApiSeedsTest.class.getResourceAsStream("/fixtures/zap/" + name)) {
            return in.readAllBytes();
        }
    }

    @Test
    void springDocSpecBecomesRequestsOnTheScanOriginWithoutDelete() throws IOException {
        JsonNode spec = OpenApiSeeds.parse(fixture("websec-api-docs.json")).orElseThrow();

        List<OpenApiSeeds.Seed> seeds = OpenApiSeeds.from(spec, ORIGIN, RISKY);

        // 13 operations, one of them DELETE; the spec's server (http://backend:8080) is ignored.
        assertThat(seeds).hasSize(12).allSatisfy(s -> assertThat(s.url()).startsWith(ORIGIN + "/api/"));
        assertThat(seeds).extracting(OpenApiSeeds.Seed::method).doesNotContain("DELETE");
        assertThat(seeds).extracting(s -> s.method() + " " + s.url()).contains(
                "PUT " + ORIGIN + "/api/targets/00000000-0000-0000-0000-000000000001/monitoring",
                "GET " + ORIGIN + "/api/targets/00000000-0000-0000-0000-000000000001");
        OpenApiSeeds.Seed createScan = seeds.stream()
                .filter(s -> s.method().equals("POST") && s.url().endsWith("/api/scans")).findFirst().orElseThrow();
        JsonNode body = JsonMapper.builder().build().readTree(createScan.body());
        assertThat(body.path("type").asString()).isEqualTo("PASSIVE"); // first enum value
        assertThat(body.path("authentication").path("accountA").path("username").asString()).isEqualTo("teste");
        assertThat(body.path("authentication").path("urls").isArray()).isTrue();
        assertThat(seeds.stream().filter(s -> s.method().equals("GET")).allMatch(s -> s.body() == null)).isTrue();
    }

    @Test
    void swaggerUiInitScriptOfJuiceShop() throws IOException {
        JsonNode spec = OpenApiSeeds.parse(fixture("juice-shop-swagger-ui-init.js")).orElseThrow();

        List<OpenApiSeeds.Seed> seeds = OpenApiSeeds.from(spec, "http://juice-shop:3000",
                Pattern.compile(ZapModule.riskyRegex("http://juice-shop:3000")));

        assertThat(seeds).singleElement().satisfies(s -> {
            assertThat(s.method()).isEqualTo("POST");
            assertThat(s.url()).isEqualTo("http://juice-shop:3000/b2b/v2/orders");
            assertThat(s.body()).contains("\"cid\":\"JS0815DE\"");
            assertThat(s.raw()).startsWith("POST http://juice-shop:3000/b2b/v2/orders HTTP/1.1\r\nHost: juice-shop:3000\r\n")
                    .contains("Content-Type: application/json\r\nContent-Length: " + s.body().getBytes(StandardCharsets.UTF_8).length)
                    .endsWith("\r\n\r\n" + s.body());
        });
    }

    @Test
    void swagger2YamlWithBasePathQueryAndRiskyPaths() {
        String yaml = """
                swagger: "2.0"
                host: outro.exemplo.com
                basePath: /v1/
                paths:
                  /pets/{petId}:
                    parameters:
                      - {name: petId, in: path, type: integer}
                    get:
                      parameters:
                        - {name: q, in: query, type: string, default: "a b"}
                        - {name: X-Trace, in: header, type: string}
                    delete: {}
                  /pets:
                    post:
                      parameters:
                        - in: body
                          name: pet
                          schema: {$ref: "#/definitions/Pet"}
                  /user/logout:
                    get: {}
                definitions:
                  Pet:
                    properties:
                      name: {type: string, example: Rex}
                      tags: {type: array, items: {type: string, format: email}}
                """;
        JsonNode spec = OpenApiSeeds.parse(yaml.getBytes(StandardCharsets.UTF_8)).orElseThrow();

        assertThat(OpenApiSeeds.from(spec, ORIGIN, RISKY)).containsExactly(
                new OpenApiSeeds.Seed("GET", ORIGIN + "/v1/pets/1?q=a%20b", null),
                new OpenApiSeeds.Seed("POST", ORIGIN + "/v1/pets", "{\"name\":\"Rex\",\"tags\":[\"teste@exemplo.com\"]}"));
    }

    @Test
    void htmlAndOtherJsonAreNotSpecs() {
        assertThat(OpenApiSeeds.parse("<!doctype html><title>x</title>".getBytes(StandardCharsets.UTF_8))).isEmpty();
        assertThat(OpenApiSeeds.parse("{\"status\":\"ok\"}".getBytes(StandardCharsets.UTF_8))).isEmpty();
        assertThat(OpenApiSeeds.parse("{\"openapi\":\"3.0.0\",\"paths\":".getBytes(StandardCharsets.UTF_8))).isEmpty();
    }

    @Test
    void serverOnTheSameOriginKeepsItsPath() {
        JsonNode spec = JsonMapper.builder().build().readTree(
                "{\"openapi\":\"3.0.0\",\"servers\":[{\"url\":\"https://loja.exemplo.com/api/v2/\"}],\"paths\":{}}");
        assertThat(OpenApiSeeds.basePath(spec, ORIGIN)).isEqualTo("/api/v2");
        assertThat(OpenApiSeeds.basePath(spec, "https://outra.com")).isEmpty();
    }
}
