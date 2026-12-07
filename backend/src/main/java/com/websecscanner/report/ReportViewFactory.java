package com.websecscanner.report;

import com.websecscanner.finding.Severity;
import com.websecscanner.scan.FindingResponse;
import com.websecscanner.scan.ScanComparison;
import com.websecscanner.scan.ScanResponse;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import tools.jackson.databind.SerializationFeature;
import tools.jackson.databind.json.JsonMapper;

/** Turns a scan into the {@link ReportView} the template reads. */
final class ReportViewFactory {

    /** Evidence can be long (ZAP alerts, technology lists): the PDF shows the start of it. */
    static final int MAX_EVIDENCE_CHARS = 1500;

    private static final JsonMapper JSON = JsonMapper.builder().enable(SerializationFeature.INDENT_OUTPUT).build();
    private final Clock clock;
    private final ZoneId zone;

    ReportViewFactory(Clock clock, ZoneId zone) {
        this.clock = clock;
        this.zone = zone;
    }

    /** The scan's texts (findings, module errors) must already be in the language of {@code labels}. */
    ReportView create(ScanResponse scan, ReportLabels labels) {
        return new Builder(labels, labels.dateTimeFormatter().withZone(zone)).create(scan);
    }

    private final class Builder {

        private final ReportLabels labels;
        private final DateTimeFormatter dateTime;

        Builder(ReportLabels labels, DateTimeFormatter dateTime) {
            this.labels = labels;
            this.dateTime = dateTime;
        }

        ReportView create(ScanResponse scan) {
            List<ReportView.SeverityCount> counts = new ArrayList<>();
            List<ReportView.Group> groups = new ArrayList<>();
            for (Severity severity : Severity.values()) {
                List<ReportView.Item> items = scan.findings().stream()
                        .filter(f -> f.severity() == severity)
                        .map(this::item)
                        .toList();
                counts.add(new ReportView.SeverityCount(severity.name(), labels.severity().get(severity), items.size()));
                if (!items.isEmpty()) {
                    groups.add(new ReportView.Group(severity.name(), labels.severityGroup(severity), items));
                }
            }
            List<ReportView.ModuleError> errors = scan.moduleErrors().entrySet().stream()
                    .map(e -> new ReportView.ModuleError(labels.module().getOrDefault(e.getKey(), e.getKey()), e.getValue()))
                    .toList();
            return new ReportView(
                    labels.text(),
                    scan.host(),
                    scan.url(),
                    labels.scanType().getOrDefault(scan.type().name(), "Scan"),
                    labels.score(scan.score() == null ? 0 : scan.score()),
                    scan.grade() == null ? "?" : scan.grade(),
                    scan.grade() == null ? "grade-unknown" : "grade-" + scan.grade(),
                    scan.score() == null ? 0 : scan.score(),
                    format(scan.finishedAt()),
                    format(clock.instant()),
                    counts,
                    errors,
                    comparison(scan.comparison()),
                    scan.findings().size(),
                    groups);
        }

        private ReportView.Comparison comparison(ScanComparison c) {
            if (c == null) {
                return null;
            }
            List<String> skipped = c.skippedModules().stream().map(m -> labels.module().getOrDefault(m, m)).toList();
            return new ReportView.Comparison(
                    labels.comparisonSummary(format(c.previousFinishedAt()), c.previousGrade(), c.previousScore(),
                            c.newCount(), c.fixed().size(), c.persistentCount()),
                    c.fixed().stream().map(f -> subject(f) == null ? f.title() : f.title() + " (" + subject(f) + ")").toList(),
                    skipped.isEmpty() ? null : labels.skipped(skipped));
        }

        private ReportView.Item item(FindingResponse f) {
            List<ReportView.Remediation> remediation = f.remediation().entrySet().stream()
                    .map(e -> new ReportView.Remediation(labels.remediation().getOrDefault(e.getKey(), e.getKey()), e.getValue()))
                    .toList();
            return new ReportView.Item(
                    f.title(),
                    f.severity().name(),
                    labels.severity().get(f.severity()),
                    labels.owaspLabel(f.owaspCategory()),
                    labels.module().getOrDefault(f.module(), f.module()),
                    f.checkId(),
                    subject(f),
                    f.change() == null ? null : labels.change().get(f.change()),
                    f.description(),
                    f.impact(),
                    remediation,
                    evidence(f.evidence()),
                    f.references());
        }

        private String format(Instant instant) {
            return instant == null ? "" : dateTime.format(instant);
        }
    }

    /** Which occurrence this is, when a check repeats; mirrors evidenceSubject in FindingItem.tsx. */
    static String subject(FindingResponse f) {
        Object library = f.evidence().get("library");
        if (library instanceof String name) {
            Object versions = f.evidence().get("versions");
            if (versions instanceof List<?> list && !list.isEmpty()) {
                return name + " " + String.join(", ", list.stream().map(String::valueOf).toList());
            }
            return name;
        }
        return f.evidence().get("name") instanceof String name ? name : null;
    }

    static String evidence(Map<String, Object> evidence) {
        if (evidence.isEmpty()) {
            return null;
        }
        String text = JSON.writeValueAsString(evidence);
        return text.length() <= MAX_EVIDENCE_CHARS ? text : text.substring(0, MAX_EVIDENCE_CHARS) + "\n…";
    }
}
