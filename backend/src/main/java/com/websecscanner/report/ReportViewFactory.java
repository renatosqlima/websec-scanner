package com.websecscanner.report;

import com.websecscanner.finding.Severity;
import com.websecscanner.scan.FindingChange;
import com.websecscanner.scan.FindingResponse;
import com.websecscanner.scan.ScanComparison;
import com.websecscanner.scan.ScanResponse;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import tools.jackson.databind.SerializationFeature;
import tools.jackson.databind.json.JsonMapper;

/** Turns a scan into the {@link ReportView} the template reads. */
final class ReportViewFactory {

    /** Evidence can be long (ZAP alerts, technology lists): the PDF shows the start of it. */
    static final int MAX_EVIDENCE_CHARS = 1500;

    private static final JsonMapper JSON = JsonMapper.builder().enable(SerializationFeature.INDENT_OUTPUT).build();
    private static final Map<FindingChange, String> CHANGE = Map.of(
            FindingChange.NEW, "Novo",
            FindingChange.PERSISTENT, "Persistente");

    private final Clock clock;
    private final DateTimeFormatter dateTime;

    ReportViewFactory(Clock clock, ZoneId zone) {
        this.clock = clock;
        this.dateTime = DateTimeFormatter.ofPattern("dd/MM/yyyy 'às' HH:mm", Locale.of("pt", "BR")).withZone(zone);
    }

    ReportView create(ScanResponse scan) {
        List<ReportView.SeverityCount> counts = new ArrayList<>();
        List<ReportView.Group> groups = new ArrayList<>();
        for (Severity severity : Severity.values()) {
            List<ReportView.Item> items = scan.findings().stream()
                    .filter(f -> f.severity() == severity)
                    .map(this::item)
                    .toList();
            counts.add(new ReportView.SeverityCount(severity.name(), ReportLabels.SEVERITY.get(severity), items.size()));
            if (!items.isEmpty()) {
                groups.add(new ReportView.Group(severity.name(),
                        "Severidade " + ReportLabels.SEVERITY.get(severity).toLowerCase(Locale.ROOT), items));
            }
        }
        List<ReportView.ModuleError> errors = scan.moduleErrors().entrySet().stream()
                .map(e -> new ReportView.ModuleError(ReportLabels.MODULE.getOrDefault(e.getKey(), e.getKey()), e.getValue()))
                .toList();
        return new ReportView(
                scan.host(),
                scan.url(),
                ReportLabels.SCAN_TYPE.getOrDefault(scan.type().name(), "Scan"),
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
        return new ReportView.Comparison(format(c.previousFinishedAt()), c.previousGrade(), c.previousScore(),
                c.newCount(), c.fixed().size(), c.persistentCount(),
                c.fixed().stream().map(f -> subject(f) == null ? f.title() : f.title() + " (" + subject(f) + ")").toList(),
                c.skippedModules().stream().map(m -> ReportLabels.MODULE.getOrDefault(m, m)).toList());
    }

    private ReportView.Item item(FindingResponse f) {
        List<ReportView.Remediation> remediation = f.remediation().entrySet().stream()
                .map(e -> new ReportView.Remediation(ReportLabels.REMEDIATION.getOrDefault(e.getKey(), e.getKey()), e.getValue()))
                .toList();
        return new ReportView.Item(
                f.title(),
                f.severity().name(),
                ReportLabels.SEVERITY.get(f.severity()),
                ReportLabels.owasp(f.owaspCategory()),
                ReportLabels.MODULE.getOrDefault(f.module(), f.module()),
                f.checkId(),
                subject(f),
                f.change() == null ? null : CHANGE.get(f.change()),
                f.description(),
                f.impact(),
                remediation,
                evidence(f.evidence()),
                f.references());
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

    private String format(Instant instant) {
        return instant == null ? "" : dateTime.format(instant);
    }
}
