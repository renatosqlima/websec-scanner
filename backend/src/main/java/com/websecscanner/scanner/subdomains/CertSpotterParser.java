package com.websecscanner.scanner.subdomains;

import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** Names under a domain from a Cert Spotter {@code /v1/issuances?expand=dns_names} answer. */
final class CertSpotterParser {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    private CertSpotterParser() {
    }

    /** Hostnames equal to or under {@code domain}, lowercase, wildcards reduced to their base name. */
    static Set<String> names(String json, String domain) {
        Set<String> names = new TreeSet<>();
        JsonNode root = JSON.readTree(json);
        for (JsonNode issuance : root) {
            for (JsonNode dnsName : issuance.path("dns_names")) {
                String name = dnsName.asString("").toLowerCase(Locale.ROOT).strip().replaceAll("\\.$", "");
                if (name.startsWith("*.")) {
                    name = name.substring(2);
                }
                if (name.equals(domain) || name.endsWith("." + domain)) {
                    names.add(name);
                }
            }
        }
        return names;
    }
}
