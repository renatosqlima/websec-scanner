package com.websecscanner.scanner.email;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

/** TXT answers captured with dig (fixtures/email/*.json: name → records). Unknown names have none. */
public final class FixtureDns implements TxtLookup {

    public static final List<String> DOMAINS =
            List.of("example.com", "github.com", "google.com", "neverssl.com", "php.net", "uol.com.br");

    final Map<String, List<String>> records;
    final List<String> queried = new ArrayList<>();

    public FixtureDns(Map<String, List<String>> records) {
        this.records = new HashMap<>(records);
    }

    public static FixtureDns load(String domain) {
        try (InputStream in = FixtureDns.class.getResourceAsStream("/fixtures/email/" + domain + ".json")) {
            if (in == null) {
                throw new IllegalArgumentException("fixture not found: " + domain);
            }
            return new FixtureDns(JsonMapper.builder().build()
                    .readValue(in, new TypeReference<Map<String, List<String>>>() { }));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    @Override
    public List<String> txt(String name) {
        queried.add(name);
        return records.getOrDefault(name, List.of());
    }
}
