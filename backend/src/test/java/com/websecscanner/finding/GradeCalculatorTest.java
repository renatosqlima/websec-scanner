package com.websecscanner.finding;

import static org.assertj.core.api.Assertions.assertThat;

import com.websecscanner.finding.GradeCalculator.ScoredCheck;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class GradeCalculatorTest {

    private final GradeCalculator calculator = new GradeCalculator();

    @Test
    void noFindingsIsAPerfectA() {
        assertThat(calculator.calculate(List.of())).isEqualTo(new Grade(100, "A"));
    }

    @Test
    void appliesPenaltyPerSeverity() {
        var grade = calculator.calculate(List.of(
                new ScoredCheck("a", Severity.CRITICAL),
                new ScoredCheck("b", Severity.HIGH),
                new ScoredCheck("c", Severity.MEDIUM),
                new ScoredCheck("d", Severity.LOW),
                new ScoredCheck("e", Severity.INFO)));
        assertThat(grade).isEqualTo(new Grade(100 - 40 - 15 - 5 - 1, "F"));
    }

    @Test
    void discountsEachCheckIdOnceUsingItsWorstSeverity() {
        var grade = calculator.calculate(List.of(
                new ScoredCheck("cookies.secure-missing", Severity.LOW),
                new ScoredCheck("cookies.secure-missing", Severity.MEDIUM),
                new ScoredCheck("cookies.secure-missing", Severity.LOW)));
        assertThat(grade).isEqualTo(new Grade(95, "A"));
    }

    @Test
    void scoreNeverGoesBelowZero() {
        var grade = calculator.calculate(List.of(
                new ScoredCheck("a", Severity.CRITICAL), new ScoredCheck("b", Severity.CRITICAL),
                new ScoredCheck("c", Severity.CRITICAL)));
        assertThat(grade).isEqualTo(new Grade(0, "F"));
    }

    @ParameterizedTest
    @CsvSource({"100,A", "90,A", "89,B", "80,B", "79,C", "70,C", "69,D", "60,D", "59,F", "0,F"})
    void letterBoundaries(int score, String letter) {
        assertThat(GradeCalculator.letter(score)).isEqualTo(letter);
    }
}
