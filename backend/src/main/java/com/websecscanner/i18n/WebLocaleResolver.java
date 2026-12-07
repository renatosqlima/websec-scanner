package com.websecscanner.i18n;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.util.Locale;
import org.springframework.web.servlet.LocaleResolver;

/**
 * Language of an API answer: the {@code lang} query parameter (used by plain links such as the
 * PDF), else the Accept-Language header the frontend sends, else English.
 */
public class WebLocaleResolver implements LocaleResolver {

    @Override
    public Locale resolveLocale(HttpServletRequest request) {
        Locale fromParam = Languages.parse(request.getParameter("lang"));
        if (fromParam != null) {
            return fromParam;
        }
        String header = request.getHeader("Accept-Language");
        return header == null || header.isBlank() ? Languages.ENGLISH : Languages.normalize(request.getLocale());
    }

    @Override
    public void setLocale(HttpServletRequest request, HttpServletResponse response, Locale locale) {
        throw new UnsupportedOperationException("The language comes from each request");
    }
}
