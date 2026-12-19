package org.kohmar.web.experiment.domain;

import org.junit.jupiter.api.Test;
import org.kohmar.web.shared.domain.ValuedEnum;

import static org.assertj.core.api.Assertions.assertThat;

class JobStatusTest {
    @Test
    void codesRemainStableAndUnknownStatusesAreNotAccepted() {
        for (var status : JobStatus.values()) {
            assertThat(ValuedEnum.fromValue(JobStatus.class, status.value())).contains(status);
        }
        assertThat(ValuedEnum.fromValue(JobStatus.class, "complete")).contains(JobStatus.COMPLETE);
        assertThat(ValuedEnum.fromValue(JobStatus.class, "deleted")).isEmpty();
    }
}
