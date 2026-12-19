package org.kohmar.web.bootstrap;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;
import java.util.Map;
import org.kohmar.web.experiment.domain.ExperimentOptions;
import org.springframework.boot.jackson.JacksonMixin;

@JacksonMixin(ExperimentOptions.class)
abstract class ExperimentOptionsMixin {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    ExperimentOptionsMixin(Map<String, Object> values) {}

    @JsonValue abstract Map<String, Object> values();
}
