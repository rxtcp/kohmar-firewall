package org.kohmar.web.bootstrap;

import com.fasterxml.jackson.annotation.JsonInclude;
import org.kohmar.web.device.domain.Command;
import org.kohmar.web.device.domain.DeviceState;
import org.kohmar.web.experiment.domain.Experiment;
import org.springframework.boot.jackson.JacksonMixin;

// Nulls in parameters, including optional rule ports, participate in command identity.
@JacksonMixin({Command.class, DeviceState.class, Experiment.class})
@JsonInclude(value = JsonInclude.Include.NON_NULL, content = JsonInclude.Include.ALWAYS)
interface DocumentMixin {}
