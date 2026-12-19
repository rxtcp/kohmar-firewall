package org.kohmar.web.bootstrap;

import com.fasterxml.jackson.annotation.JsonValue;
import org.kohmar.web.experiment.domain.JobStatus;
import org.springframework.boot.jackson.JacksonMixin;

@JacksonMixin(JobStatus.class)
interface JobStatusMixin {
    @JsonValue String value();
}
