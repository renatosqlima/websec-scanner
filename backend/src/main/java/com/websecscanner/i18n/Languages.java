package com.websecscanner.i18n;

import java.util.Locale;

/**
 * The two languages of the product: English (default) and Brazilian Portuguese. Any request locale
 * maps to one of them: Portuguese of any region becomes pt-BR, everything else English.
 */
public final class Languages {

    public static final Locale ENGLISH = Locale.ENGLISH;
    public static final Locale PORTUGUESE = Locale.of("pt", "BR");

    private Languages() {}

    public static Locale normalize(Locale locale) {
        return locale != null && "pt".equals(locale.getLanguage()) ? PORTUGUESE : ENGLISH;
    }

    /** "pt-BR", "pt", "en"... from a query parameter; null when absent or unknown. */
    public static Locale parse(String tag) {
        if (tag == null || tag.isBlank()) {
            return null;
        }
        return normalize(Locale.forLanguageTag(tag.strip()));
    }

    public static boolean isPortuguese(Locale locale) {
        return PORTUGUESE.equals(normalize(locale));
    }
}
