package com.websecscanner.report;

import java.util.List;

/** Everything the PDF template shows, already formatted in the report's language. */
public record ReportView(
        ReportLabels.Text t,
        String host,
        String url,
        String scanType,
        String scoreLine,
        String grade,
        String gradeClass,
        int score,
        String finishedAt,
        String generatedAt,
        List<SeverityCount> severityCounts,
        List<ModuleError> moduleErrors,
        Comparison comparison,
        int findingCount,
        List<Group> groups) {

    public record SeverityCount(String key, String label, int count) {
    }

    public record ModuleError(String module, String message) {
    }

    public record Comparison(String summary, List<String> fixed, String skipped) {
    }

    public record Group(String key, String label, List<Item> findings) {
    }

    public record Item(String title, String severityKey, String severity, String owasp, String module, String checkId,
            String subject, String change, String description, String impact, List<Remediation> remediation,
            String evidence, List<String> references) {
    }

    public record Remediation(String label, String text) {
    }
}
