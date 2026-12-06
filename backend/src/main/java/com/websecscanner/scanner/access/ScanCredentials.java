package com.websecscanner.scanner.access;

import java.util.List;

/**
 * How to log in to the target with two test accounts, and which pages belong to account A. Only in
 * memory: the api seals it into the queue message, the worker opens it right before the scan and it
 * is never written to the database or to logs ({@link #toString()} hides the passwords).
 *
 * @param loginUrl same exact host as the scan target
 * @param tokenPath JSON login only: dotted path of a bearer token in the response (e.g.
 *     {@code authentication.token}); null means the session is the cookies set by the login
 * @param urls pages of account A (same host), checked as A, as B and without login
 */
public record ScanCredentials(
        LoginType loginType,
        String loginUrl,
        String usernameField,
        String passwordField,
        String tokenPath,
        Account accountA,
        Account accountB,
        List<String> urls) {

    public enum LoginType {
        /** POST application/x-www-form-urlencoded. */
        FORM,
        /** POST application/json. */
        JSON
    }

    public record Account(String username, String password) {
        @Override
        public String toString() {
            return "Account[username=" + username + ", password=***]";
        }
    }

    public ScanCredentials {
        urls = urls == null ? List.of() : List.copyOf(urls);
    }
}
