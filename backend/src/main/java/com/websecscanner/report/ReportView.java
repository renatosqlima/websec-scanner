package com.websecscanner.report;

import java.util.List;

/** Everything the PDF template shows, already formatted in pt-BR. */
public record ReportView(
        String host,
        String url,
        String scanType,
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

    public record Comparison(String previousDate, String previousGrade, Integer previousScore, int newCount,
            int fixedCount, int persistentCount, List<String> fixed, List<String> skippedModules) {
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
