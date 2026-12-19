package org.kohmar.web.device.application;

import java.time.Instant;
import java.util.Optional;
import org.kohmar.web.device.domain.Command;
import org.kohmar.web.device.domain.CommandRequest;
import org.kohmar.web.device.domain.DeviceState;
import org.kohmar.web.device.domain.DeviceStore;
import org.kohmar.web.device.domain.Telemetry;
import org.springframework.context.annotation.DependsOn;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@DependsOn("legacyDataImport")
class Devices implements DeviceOperations {
    private final DeviceStore store;

    Devices(DeviceStore store) {
        this.store = store;
    }

    @Override
    @Transactional
    public DeviceState.Receipt exchange(Telemetry frame) {
        var exchange = store.lock(frame.deviceId()).exchange(frame, Instant.now());
        store.save(frame.deviceId(), exchange.state());
        return exchange.receipt();
    }

    @Override
    @Transactional
    public Command enqueue(String device, String operator, CommandRequest request) {
        var state = store.lock(device);
        var command = state.enqueue(device, operator, request, Instant.now());
        store.save(device, state);
        return command;
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<DeviceState> view(String device) {
        return store.find(device);
    }
}
