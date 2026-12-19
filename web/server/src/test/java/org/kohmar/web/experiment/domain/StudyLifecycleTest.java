package org.kohmar.web.experiment.domain;

import org.junit.jupiter.api.Test;
import org.kohmar.web.shared.domain.ValuedEnum;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class StudyLifecycleTest {
    @Test
    void terminalStatesCannotRestartOrAcceptLateSuccess() {
        for (var status : Study.Status.values()) {
            assertThat(ValuedEnum.fromValue(Study.Status.class, status.value())).contains(status);
            if (status.terminal())
                for (var next : Study.Status.values())
                    assertThatThrownBy(() -> status.to(next)).isInstanceOf(Study.Rejected.class);
        }
        assertThat(ValuedEnum.fromValue(Study.Status.class, "bad")).isEmpty();
        assertThatThrownBy(() -> Study.Status.CANCELLING.to(Study.Status.COMPLETE))
                .isInstanceOf(Study.Rejected.class);
    }

    @Test
    void zeroWarmupDoesNotEnterWarmupAndACompleteAttemptIsImmutable() {
        var phase = Study.Phase.QUEUED.to(Study.Phase.PREPARING).to(Study.Phase.MEASURING)
                .to(Study.Phase.DRAINING).to(Study.Phase.VALIDATING).to(Study.Phase.COMPLETE);
        for (var next : Study.Phase.values()) {
            assertThat(ValuedEnum.fromValue(Study.Phase.class, next.value())).contains(next);
            assertThatThrownBy(() -> phase.to(next)).isInstanceOf(Study.Rejected.class);
        }
        assertThat(ValuedEnum.fromValue(Study.Phase.class, "bad")).isEmpty();
        assertThatThrownBy(() -> Study.Phase.QUEUED.to(Study.Phase.COMPLETE)).isInstanceOf(Study.Rejected.class);
    }
}
