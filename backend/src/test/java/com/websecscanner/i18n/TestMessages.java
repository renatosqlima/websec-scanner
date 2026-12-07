package com.websecscanner.i18n;

import org.springframework.context.support.ResourceBundleMessageSource;

/** Resolves stored message codes (see {@link I18n#code}) in unit tests, with the app's message bundles. */
public final class TestMessages {

    private static final I18n I18N;

    static {
        ResourceBundleMessageSource source = new ResourceBundleMessageSource();
        source.setBasename("messages");
        source.setDefaultEncoding("UTF-8");
        source.setFallbackToSystemLocale(false);
        I18N = new I18n(source);
    }

    private TestMessages() {
    }

    public static String en(String stored) {
        return I18N.stored(Languages.ENGLISH, stored);
    }

    public static String pt(String stored) {
        return I18N.stored(Languages.PORTUGUESE, stored);
    }
}
