package com.websecscanner.report;

import com.openhtmltopdf.outputdevice.helper.ExternalResourceControlPriority;
import com.openhtmltopdf.pdfboxout.PdfRendererBuilder;
import com.websecscanner.scan.ScanResponse;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.time.Clock;
import java.time.ZoneId;
import org.jsoup.Jsoup;
import org.jsoup.helper.W3CDom;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;
import org.thymeleaf.TemplateEngine;
import org.thymeleaf.context.Context;
import org.thymeleaf.templatemode.TemplateMode;
import org.thymeleaf.templateresolver.ClassLoaderTemplateResolver;

/**
 * Renders a finished scan as a PDF: Thymeleaf fills templates/pdf/report.html, jsoup turns it into
 * a well-formed DOM and OpenHTMLtoPDF lays it out. Everything that came from the target (evidence,
 * header values) goes through th:text, so it is escaped; and the renderer may not load any external
 * resource, so nothing in a report can make the server fetch a URL.
 */
@Component
@Profile("api")
public class ReportPdfRenderer {

    private final TemplateEngine engine = new TemplateEngine();
    private final ReportViewFactory views;

    public ReportPdfRenderer(Clock clock,
            @Value("${scanner.report.time-zone:America/Sao_Paulo}") ZoneId zone) {
        ClassLoaderTemplateResolver resolver = new ClassLoaderTemplateResolver();
        resolver.setPrefix("templates/pdf/");
        resolver.setSuffix(".html");
        resolver.setTemplateMode(TemplateMode.HTML);
        resolver.setCharacterEncoding("UTF-8");
        resolver.setCacheable(true);
        engine.setTemplateResolver(resolver);
        this.views = new ReportViewFactory(clock, zone);
    }

    /** Renders in the language of {@code labels}; the scan's texts must already be in it. */
    public byte[] render(ScanResponse scan, ReportLabels labels) {
        Context context = new Context(labels.locale());
        context.setVariable("report", views.create(scan, labels));
        String html = engine.process("report", context);

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try {
            PdfRendererBuilder builder = new PdfRendererBuilder();
            builder.useFastMode();
            builder.withW3cDocument(new W3CDom().fromJsoup(Jsoup.parse(html)), "about:blank");
            builder.useExternalResourceAccessControl((uri, type) -> false,
                    ExternalResourceControlPriority.RUN_BEFORE_RESOLVING_URI);
            builder.useExternalResourceAccessControl((uri, type) -> false,
                    ExternalResourceControlPriority.RUN_AFTER_RESOLVING_URI);
            builder.toStream(out);
            builder.run();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        return out.toByteArray();
    }
}
