package com.websecscanner.scanner.subdomains;

import java.util.List;
import java.util.Locale;
import java.util.Optional;

/**
 * Hosting services where a subdomain that still points to a deleted app, bucket or site can be
 * claimed by someone else (based on the "vulnerable" entries of the community list
 * can-i-take-over-xyz). Either the CNAME target no longer exists (NXDOMAIN) or the service answers
 * with its own "not found" page, matched by {@code fingerprint}.
 */
final class TakeoverProviders {

    /**
     * @param suffixes CNAME targets of the service
     * @param fingerprint text of the service's page for an unclaimed name; null when only NXDOMAIN counts
     */
    record Provider(String name, List<String> suffixes, String fingerprint) {

        boolean matches(String cname) {
            String c = cname.toLowerCase(Locale.ROOT);
            return suffixes.stream().anyMatch(s -> c.endsWith(s) || c.equals(s.substring(1)));
        }
    }

    static final List<Provider> PROVIDERS = List.of(
            new Provider("AWS S3", List.of(".s3.amazonaws.com", ".s3-website.amazonaws.com"), "NoSuchBucket"),
            new Provider("GitHub Pages", List.of(".github.io"), "There isn't a GitHub Pages site here."),
            new Provider("Heroku", List.of(".herokuapp.com", ".herokudns.com"), "No such app"),
            new Provider("Microsoft Azure", List.of(".azurewebsites.net", ".cloudapp.net", ".cloudapp.azure.com",
                    ".trafficmanager.net", ".blob.core.windows.net", ".azure-api.net", ".azureedge.net",
                    ".azurecontainer.io", ".database.windows.net", ".azurehdinsight.net", ".redis.cache.windows.net",
                    ".search.windows.net", ".servicebus.windows.net", ".visualstudio.com"), null),
            new Provider("Bitbucket", List.of(".bitbucket.io"), "Repository not found"),
            new Provider("Shopify", List.of(".myshopify.com"), "Sorry, this shop is currently unavailable"),
            new Provider("Fastly", List.of(".fastly.net"), "Fastly error: unknown domain"),
            new Provider("Pantheon", List.of(".pantheonsite.io"), "The gods are wise, but do not know of the site which you seek"),
            new Provider("Surge.sh", List.of(".surge.sh"), "project not found"),
            new Provider("Tumblr", List.of(".domains.tumblr.com"), "Whatever you were looking for doesn't currently exist at this address"),
            new Provider("Readme.io", List.of(".readme.io"), "Project doesnt exist... yet!"),
            new Provider("Ngrok", List.of(".ngrok.io"), "Tunnel not found"),
            new Provider("Help Scout", List.of(".helpscoutdocs.com"), "No settings were found for this company:"),
            new Provider("Zendesk", List.of(".zendesk.com"), "Help Center Closed"),
            new Provider("Agile CRM", List.of(".agilecrm.com"), "Sorry, this page is no longer available."),
            new Provider("Wordpress.com", List.of(".wordpress.com"), "Do you want to register"));

    private TakeoverProviders() {
    }

    static Optional<Provider> forCname(String cname) {
        return PROVIDERS.stream().filter(p -> p.matches(cname)).findFirst();
    }
}
