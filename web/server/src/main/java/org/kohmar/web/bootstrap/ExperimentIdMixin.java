package org.kohmar.web.bootstrap;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;
import java.util.UUID;
import org.kohmar.web.experiment.domain.ExperimentId;
import org.springframework.boot.jackson.JacksonMixin;

@JacksonMixin(ExperimentId.class)
abstract class ExperimentIdMixin {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    ExperimentIdMixin(UUID value) {}

    @JsonValue abstract UUID value();
}
