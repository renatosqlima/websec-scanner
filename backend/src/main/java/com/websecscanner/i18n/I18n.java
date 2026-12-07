package com.websecscanner.i18n;

import java.util.Arrays;
import java.util.Locale;
import org.springframework.context.MessageSource;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.stereotype.Component;

/**
 * User-facing texts from {@code messages*.properties}, in the language of the current request
 * (English when there is none, such as in the worker).
 */
@Component
public class I18n {

    /** Marks a stored message code (see {@link #code}); plain stored text is shown as is. */
    private static final String CODE_PREFIX = "@";
    private static final String SEPARATOR = "\u001F";
    /** An argument that is itself a message key, translated too (see {@link #key}). */
    private static final String KEY_ARG = "#";

    private final MessageSource messages;

    public I18n(MessageSource messages) {
        this.messages = messages;
    }

    public Locale locale() {
        return Languages.normalize(LocaleContextHolder.getLocale());
    }

    public String get(String key, Object... args) {
        return get(locale(), key, args);
    }

    public String get(Locale locale, String key, Object... args) {
        return messages.getMessage(key, args, Languages.normalize(locale));
    }

    /**
     * A message to store now and translate when it is read (module errors are written by the worker,
     * which has no request language). Arguments are plain strings.
     */
    public static String code(String key, Object... args) {
        StringBuilder out = new StringBuilder(CODE_PREFIX).append(key);
        for (Object arg : args) {
            out.append(SEPARATOR).append(arg);
        }
        return out.toString();
    }

    /** An argument of {@link #code} that is translated as a message key when read. */
    public static String key(String messageKey) {
        return KEY_ARG + messageKey;
    }

    /** A stored message in the current language: codes are resolved, older plain texts kept. */
    public String stored(String value) {
        return stored(locale(), value);
    }

    public String stored(Locale locale, String value) {
        if (value == null || !value.startsWith(CODE_PREFIX)) {
            return value;
        }
        Locale language = Languages.normalize(locale);
        String[] parts = value.substring(CODE_PREFIX.length()).split(SEPARATOR, -1);
        Object[] args = Arrays.stream(parts, 1, parts.length)
                .map(arg -> arg.startsWith(KEY_ARG) ? messages.getMessage(arg.substring(1), null, arg, language) : arg)
                .toArray();
        return messages.getMessage(parts[0], args, value, language);
    }
}
