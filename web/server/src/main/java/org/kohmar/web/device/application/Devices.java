package org.kohmar.web.device.application;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.kohmar.web.device.domain.Command;
import org.kohmar.web.device.domain.CommandRequest;
import org.kohmar.web.device.domain.DeviceState;
import org.kohmar.web.device.domain.DeviceStore;
import org.kohmar.web.device.domain.HistoryPoint;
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
        var previous = store.lock(frame.deviceId());
        var before = Map.copyOf(previous.commands());
        long highWater = previous.acknowledgements().getOrDefault(frame.bootId(), 0L);
        var exchange = previous.exchange(frame, Instant.now());
        store.save(frame.deviceId(), exchange.state());
        if (previous != exchange.state()) {
            store.record(frame, highWater);
            if (frame.snapshot().get("mode_guard") instanceof Map<?, ?> guard
                    && "restored".equals(guard.get("phase")) && guard.get("command_id") instanceof String id
                    && (previous.snapshot() == null || !guard.equals(previous.snapshot().get("mode_guard")))) {
                var command = exchange.state().commands().get(id);
                if (command != null) store.log(command, "restored");
            }
        }
        exchange.state().commands().forEach((id, command) -> {
            if (!command.equals(before.get(id))) store.log(command, command.status());
        });
        return exchange.receipt();
    }

    @Override
    @Transactional
    public Command enqueue(String device, String operator, CommandRequest request) {
        var state = store.lock(device);
        boolean fresh = !state.commands().containsKey(request.commandId());
        var command = state.enqueue(device, operator, request, Instant.now());
        store.save(device, state);
        if (fresh) store.log(command, command.status());
        return command;
    }

    @Override
    @Transactional(readOnly = true)
    public List<HistoryPoint> history(String device, int minutes) {
        return store.history(device, minutes);
    }

    @Override
    @Transactional(readOnly = true)
    public List<Map<String, Object>> audit(String device, int minutes) {
        return store.audit(device, minutes);
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<DeviceState> view(String device) {
        return store.find(device);
    }
}
