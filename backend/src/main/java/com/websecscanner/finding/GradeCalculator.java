package com.websecscanner.finding;

import java.util.Collection;
import java.util.HashMap;
import java.util.Map;
import org.springframework.stereotype.Component;

/**
 * Starts at 100 and discounts each distinct checkId once, by its most severe occurrence:
 * CRITICAL -40, HIGH -15, MEDIUM -5, LOW -1, INFO 0 (minimum 0).
 * A >= 90, B >= 80, C >= 70, D >= 60, F < 60. Keep in sync with CLAUDE.md.
 */
@Component
public class GradeCalculator {

    public record ScoredCheck(String checkId, Severity severity) {
    }

    public Grade calculate(Collection<ScoredCheck> checks) {
        Map<String, Integer> penaltyByCheck = new HashMap<>();
        for (ScoredCheck check : checks) {
            penaltyByCheck.merge(check.checkId(), penalty(check.severity()), Math::max);
        }
        int score = Math.max(0, 100 - penaltyByCheck.values().stream().mapToInt(Integer::intValue).sum());
        return new Grade(score, letter(score));
    }

    static int penalty(Severity severity) {
        return switch (severity) {
            case CRITICAL -> 40;
            case HIGH -> 15;
            case MEDIUM -> 5;
            case LOW -> 1;
            case INFO -> 0;
        };
    }

    static String letter(int score) {
        if (score >= 90) {
            return "A";
        }
        if (score >= 80) {
            return "B";
        }
        if (score >= 70) {
            return "C";
        }
        if (score >= 60) {
            return "D";
        }
        return "F";
    }
}
