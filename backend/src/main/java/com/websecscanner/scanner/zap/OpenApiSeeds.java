package com.websecscanner.scanner.zap;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;
import tools.jackson.dataformat.yaml.YAMLMapper;

/**
 * Turns a site's OpenAPI 3 or Swagger 2 document into sample requests for ZAP to attack: path and
 * query parameters and JSON bodies filled from the examples and types of the spec. GET, POST, PUT
 * and PATCH only: DELETE never runs, and ZAP's own importer is not used because it sends every
 * operation. Requests always go to the scan's origin, whatever host the spec names.
 */
final class OpenApiSeeds {

    /** Where specs usually live; the last two are swagger-ui-express pages with the spec inline. */
    static final List<String> SPEC_PATHS = List.of("/openapi.json", "/openapi.yaml", "/v3/api-docs", "/swagger.json",
            "/swagger.yaml", "/v2/api-docs", "/api-docs", "/api-docs/swagger.json", "/api/openapi.json",
            "/api/swagger.json", "/swagger/v1/swagger.json", "/api-docs/swagger-ui-init.js", "/swagger-ui-init.js");
    static final int MAX_REQUESTS = 100;
    static final Set<String> METHODS = Set.of("get", "post", "put", "patch");
    private static final int MAX_DEPTH = 6;
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final YAMLMapper YAML = YAMLMapper.builder().build();
    private static final JsonNodeFactory NODES = JsonNodeFactory.instance;

    /** One request for ZAP: an absolute URL on the scan's origin, and a JSON body or null. */
    record Seed(String method, String url, String body) {

        /** The raw HTTP request for ZAP's core/sendRequest. */
        String raw() {
            URI uri = URI.create(url);
            String host = uri.getHost() + (uri.getPort() == -1 ? "" : ":" + uri.getPort());
            StringBuilder request = new StringBuilder(method).append(' ').append(url).append(" HTTP/1.1\r\n")
                    .append("Host: ").append(host).append("\r\n")
                    .append("Accept: application/json\r\n");
            if (body == null) {
                return request.append("\r\n").toString();
            }
            return request.append("Content-Type: application/json\r\n")
                    .append("Content-Length: ").append(body.getBytes(StandardCharsets.UTF_8).length).append("\r\n\r\n")
                    .append(body).toString();
        }
    }

    private OpenApiSeeds() {
    }

    /** A spec from a body: JSON, YAML, or the {@code swaggerDoc} object of a swagger-ui init script. */
    static Optional<JsonNode> parse(byte[] body) {
        String text = new String(body, StandardCharsets.UTF_8);
        JsonNode node = null;
        int inline = text.indexOf("\"swaggerDoc\":");
        try {
            if (inline >= 0) {
                // The object is followed by the rest of the script.
                node = JSON.readerFor(JsonNode.class).without(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
                        .readValue(text.substring(inline + "\"swaggerDoc\":".length()));
            } else if (text.stripLeading().startsWith("{")) {
                node = JSON.readTree(text);
            } else if (text.contains("openapi:") || text.contains("swagger:")) {
                node = YAML.readTree(text);
            }
        } catch (RuntimeException e) {
            return Optional.empty();
        }
        boolean spec = node != null && node.isObject() && node.path("paths").isObject()
                && (node.has("openapi") || node.has("swagger"));
        return spec ? Optional.of(node) : Optional.empty();
    }

    /** The sample requests, at most {@link #MAX_REQUESTS}, without URLs matching {@code skip}. */
    static List<Seed> from(JsonNode spec, String origin, Pattern skip) {
        String base = basePath(spec, origin);
        List<Seed> seeds = new ArrayList<>();
        for (Map.Entry<String, JsonNode> path : spec.path("paths").properties()) {
            for (Map.Entry<String, JsonNode> op : path.getValue().properties()) {
                String method = op.getKey().toLowerCase();
                if (!METHODS.contains(method) || seeds.size() >= MAX_REQUESTS) {
                    continue;
                }
                List<JsonNode> params = new ArrayList<>();
                path.getValue().path("parameters").forEach(p -> params.add(resolve(spec, p, 0)));
                op.getValue().path("parameters").forEach(p -> params.add(resolve(spec, p, 0)));
                String url = origin + base + fillPath(path.getKey(), params) + query(params);
                if (skip.matcher(url).matches()) {
                    continue;
                }
                JsonNode body = method.equals("get") ? null : bodySchema(spec, op.getValue(), params)
                        .map(schema -> sample(spec, schema, 0)).orElse(null);
                seeds.add(new Seed(method.toUpperCase(), url, body == null ? null : JSON.writeValueAsString(body)));
            }
        }
        return seeds;
    }

    /** OpenAPI 3 servers[0] (only its path, or nothing if on another origin), Swagger 2 basePath. */
    static String basePath(JsonNode spec, String origin) {
        String server = spec.has("openapi") ? spec.path("servers").path(0).path("url").asString("")
                : spec.path("basePath").asString("");
        if (server.startsWith("http://") || server.startsWith("https://")) {
            URI uri = URI.create(server);
            String serverOrigin = ZapAlertParser.origin(uri);
            server = serverOrigin.equals(origin) && uri.getRawPath() != null ? uri.getRawPath() : "";
        }
        if (!server.startsWith("/")) {
            return "";
        }
        return server.endsWith("/") ? server.substring(0, server.length() - 1) : server;
    }

    private static String fillPath(String template, List<JsonNode> params) {
        String path = template;
        for (JsonNode p : params) {
            if ("path".equals(p.path("in").asString())) {
                path = path.replace("{" + p.path("name").asString() + "}", encode(scalar(p)));
            }
        }
        return path.replaceAll("\\{[^}/]*}", "1");
    }

    private static String query(List<JsonNode> params) {
        List<String> pairs = new ArrayList<>();
        for (JsonNode p : params) {
            if ("query".equals(p.path("in").asString()) && !p.path("name").asString("").isEmpty()) {
                pairs.add(encode(p.path("name").asString()) + "=" + encode(scalar(p)));
            }
        }
        return pairs.isEmpty() ? "" : "?" + String.join("&", pairs);
    }

    private static Optional<JsonNode> bodySchema(JsonNode spec, JsonNode op, List<JsonNode> params) {
        JsonNode requestBody = resolve(spec, op.path("requestBody"), 0);
        for (Map.Entry<String, JsonNode> content : requestBody.path("content").properties()) {
            if (content.getKey().contains("json")) {
                return Optional.of(content.getValue().path("schema"));
            }
        }
        for (JsonNode p : params) { // Swagger 2
            if ("body".equals(p.path("in").asString())) {
                return Optional.of(p.path("schema"));
            }
        }
        return Optional.empty();
    }

    /** A value for a parameter: its example, default or first enum value, else one of its type. */
    private static String scalar(JsonNode param) {
        JsonNode schema = param.has("schema") ? param.path("schema") : param;
        for (JsonNode candidate : List.of(param.path("example"), schema.path("example"), schema.path("default"),
                schema.path("enum").path(0))) {
            if (candidate.isValueNode() && !candidate.isNull()) {
                return candidate.asString();
            }
        }
        return switch (schema.path("type").asString("")) {
            case "integer", "number" -> "1";
            case "boolean" -> "true";
            default -> schema.path("format").asString("").equals("uuid") ? "00000000-0000-0000-0000-000000000001" : "1";
        };
    }

    static JsonNode sample(JsonNode spec, JsonNode schema, int depth) {
        schema = resolve(spec, schema, 0);
        if (depth > MAX_DEPTH) {
            return NODES.nullNode();
        }
        for (String field : List.of("example", "default")) {
            if (schema.has(field)) {
                return schema.get(field);
            }
        }
        if (schema.path("enum").isArray() && !schema.path("enum").isEmpty()) {
            return schema.path("enum").get(0);
        }
        if (schema.path("allOf").isArray()) {
            ObjectNode merged = NODES.objectNode();
            for (JsonNode part : schema.path("allOf")) {
                if (sample(spec, part, depth + 1) instanceof ObjectNode object) {
                    merged.setAll(object);
                }
            }
            return merged;
        }
        for (String choice : List.of("oneOf", "anyOf")) {
            if (schema.path(choice).isArray() && !schema.path(choice).isEmpty()) {
                return sample(spec, schema.path(choice).get(0), depth + 1);
            }
        }
        String type = schema.path("type").asString(schema.has("properties") ? "object" : "");
        return switch (type) {
            case "object" -> {
                ObjectNode object = NODES.objectNode();
                for (Map.Entry<String, JsonNode> property : schema.path("properties").properties()) {
                    object.set(property.getKey(), sample(spec, property.getValue(), depth + 1));
                }
                yield object;
            }
            case "array" -> {
                ArrayNode array = NODES.arrayNode();
                array.add(sample(spec, schema.path("items"), depth + 1));
                yield array;
            }
            case "integer", "number" -> NODES.numberNode(1);
            case "boolean" -> NODES.booleanNode(true);
            case "string" -> NODES.stringNode(switch (schema.path("format").asString("")) {
                case "email" -> "teste@exemplo.com";
                case "date" -> "2026-01-01";
                case "date-time" -> "2026-01-01T00:00:00Z";
                case "uuid" -> "00000000-0000-0000-0000-000000000001";
                default -> "teste";
            });
            default -> NODES.stringNode("teste");
        };
    }

    /** Follows local {@code $ref}s ({@code #/components/...}, {@code #/definitions/...}). */
    private static JsonNode resolve(JsonNode spec, JsonNode node, int hops) {
        String ref = node.path("$ref").asString("");
        if (!ref.startsWith("#/") || hops > MAX_DEPTH) {
            return node;
        }
        JsonNode target = spec;
        for (String part : ref.substring(2).split("/")) {
            target = target.path(part.replace("~1", "/").replace("~0", "~"));
        }
        return target.isMissingNode() ? NODES.objectNode() : resolve(spec, target, hops + 1);
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
    }
}
