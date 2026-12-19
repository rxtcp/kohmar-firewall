package org.kohmar.web.device.application;

import java.util.Optional;
import org.kohmar.web.device.domain.Command;
import org.kohmar.web.device.domain.CommandRequest;
import org.kohmar.web.device.domain.DeviceState;
import org.kohmar.web.device.domain.Telemetry;

public interface DeviceOperations {
    DeviceState.Receipt exchange(Telemetry frame);
    Command enqueue(String device, String operator, CommandRequest command);
    Optional<DeviceState> view(String device);
}
