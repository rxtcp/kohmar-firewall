package org.kohmar.web.experiment.domain;

import java.util.List;
import java.util.Set;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;
import org.kohmar.web.experiment.domain.StudyMatrix.Factors;
import org.kohmar.web.experiment.domain.StudyMatrix.Limits;
import org.kohmar.web.experiment.domain.StudyMatrix.Schedule;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class StudyMatrixTest {
    private static final List<String> REGISTRY = IntStream.range(0, 10).mapToObj(i -> "fixture-" + i).toList();
    private static final Limits LIMITS = new Limits(2000, Long.MAX_VALUE, Long.MAX_VALUE);
    private static final Schedule TIMING = new Schedule(30, 300, 0, 0, 10, 1701);
    private static final Factors INPUT = new Factors(REGISTRY, List.of(128, 256, 512, 1024, 2048),
            List.of(1, 5, 10, 50), List.of(1));

    @Test
    void fullReferenceRegistryPlansTwoThousandDistinctPairedRuns() {
        var matrix = StudyMatrix.plan(INPUT, TIMING, LIMITS, v -> "");
        assertThat(matrix.variants()).hasSize(200).doesNotHaveDuplicates();
        assertThat(matrix.order()).hasSize(2000).doesNotHaveDuplicates();
        assertThat(matrix.seconds()).isEqualTo(660000);
        assertThat(matrix.seconds()).isEqualTo(7 * 86400 + 15 * 3600 + 20 * 60);
        assertThat(matrix.messages()).isEqualTo(5L * 10 * 10 * 300 * 66);
        assertThat(matrix).isEqualTo(StudyMatrix.plan(INPUT, TIMING, LIMITS, v -> ""));
        assertThat(matrix.order()).isNotEqualTo(StudyMatrix.plan(INPUT, new Schedule(30, 300, 0, 0, 10, 42),
                LIMITS, v -> "").order());
        for (int i = 0; i < 2000; i += 10) {
            var block = matrix.order().subList(i, i + 10);
            assertThat(block.stream().map(t -> t.variant().transport())).containsExactlyInAnyOrderElementsOf(REGISTRY);
            assertThat(block.stream().map(t -> t.variant().size())).containsOnly(block.getFirst().variant().size());
            assertThat(block.stream().map(t -> t.variant().rate())).containsOnly(block.getFirst().variant().rate());
            assertThat(block.stream().map(StudyMatrix.Trial::repeat)).containsOnly(block.getFirst().repeat());
        }
    }

    @Test
    void exclusionIsExplicitAndARejectedVariantNeverReappears() {
        var skip = Set.of("fixture-3");
        var matrix = StudyMatrix.plan(INPUT, TIMING, LIMITS, v -> skip.contains(v.transport()) ? "incompatible" : "");
        assertThat(matrix.variants()).hasSize(180);
        assertThat(matrix.excluded()).hasSize(20);
        assertThat(matrix.order()).hasSize(1800);
        assertThat(matrix.order()).noneMatch(trial -> skip.contains(trial.variant().transport()));
        assertThatThrownBy(() -> StudyMatrix.plan(INPUT, TIMING, LIMITS, v -> "unsupported"))
                .isInstanceOf(Study.Rejected.class);
    }

    @Test
    void reservationsCoverTheInterruptedAndReplacementAttempts() {
        var single = new Factors(List.of("a"), List.of(256), List.of(5), List.of(1));
        var oneSecond = new Schedule(0, 1, 0, 0, 1, 42);
        long bytes = 2L * ((2L << 20) + 4096L * 5);
        var minimum = new Limits(1, 5, bytes);
        assertThat(StudyMatrix.plan(single, oneSecond, minimum, v -> "").bytes()).isEqualTo(bytes);
        assertThatThrownBy(() -> StudyMatrix.plan(single, oneSecond, new Limits(1, 5, bytes - 1), v -> ""))
                .isInstanceOf(Study.Rejected.class).hasMessage("quota");
    }

    @Test
    void capacitiesAreCheckedBeforeAllocationAndArithmeticCannotWrap() {
        assertThatThrownBy(() -> StudyMatrix.plan(INPUT, TIMING, new Limits(2000, Long.MAX_VALUE, 4096), v -> ""))
                .isInstanceOf(Study.Rejected.class).hasMessage("quota");
        for (var values : List.of(List.of(0), List.of(1, 1), List.of(-1), List.<Integer>of())) {
            var factors = new Factors(REGISTRY, List.of(512), values, List.of(1));
            assertThatThrownBy(() -> StudyMatrix.plan(factors, TIMING, LIMITS, v -> ""))
                    .isInstanceOf(Study.Rejected.class);
        }
        var huge = IntStream.rangeClosed(1, 65537).boxed().toList();
        var factors = new Factors(REGISTRY, huge, huge, huge);
        assertThatThrownBy(() -> StudyMatrix.plan(factors, new Schedule(0, 1, 0, 0, Integer.MAX_VALUE, 7), LIMITS, v -> ""))
                .isInstanceOf(Study.Rejected.class).hasMessage("quota");
        assertThatThrownBy(() -> StudyMatrix.plan(INPUT, new Schedule(0, 1, 0, 0, 0, 7), LIMITS, v -> ""))
                .isInstanceOf(Study.Rejected.class);
    }
}
