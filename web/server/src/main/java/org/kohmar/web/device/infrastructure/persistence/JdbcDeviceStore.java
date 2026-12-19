package org.kohmar.web.device.infrastructure.persistence;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.jspecify.annotations.Nullable;
import org.kohmar.web.device.domain.Command;
import org.kohmar.web.device.domain.DeviceState;
import org.kohmar.web.device.domain.DeviceStore;
import org.kohmar.web.device.domain.HistoryPoint;
import org.kohmar.web.device.domain.Telemetry;
import org.springframework.stereotype.Repository;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;

@Repository
class JdbcDeviceStore implements DeviceStore {
    private final DeviceRepository repository;
    private final ObjectMapper mapper;

    JdbcDeviceStore(DeviceRepository repository, ObjectMapper mapper) {
        this.repository = repository;
        this.mapper = mapper;
    }

    @Override
    public Optional<DeviceState> find(String device) {
        return repository.findState(device).map(this::read);
    }

    @Override
    public DeviceState lock(String device) {
        repository.insertIfAbsent(device, "{}");
        return read(repository.lockState(device));
    }

    private DeviceState read(String document) {
        return mapper.readValue(document, DeviceState.class);
    }

    @Override
    public void save(String device, DeviceState state) {
        if (repository.saveState(device, mapper.writeValueAsString(state)) != 1)
            throw new IllegalStateException("Device row disappeared during exchange");
    }
    private static Map<?, ?> fields(@Nullable Object value) {
        return value instanceof Map<?, ?> map ? map : Map.of();
    }

    private static @Nullable Double metric(@Nullable Object value) {
        if (value == null) return null;
        try {
            double number = Double.parseDouble(value.toString());
            return number >= 0 && number <= 1e24 ? number : null;
        } catch (NumberFormatException ignored) {
            return null;
        }
    }

    @Override
    public void record(Telemetry frame, long previousSequence) {
        var metrics = fields(frame.snapshot().get("metrics"));
        var traffic = fields(metrics.get("traffic"));
        int alerts = (int) frame.events().stream().filter(event -> "alert".equals(event.get("type"))
                && Long.parseLong(String.valueOf(event.get("sequence"))) > previousSequence).count();
        Double total = metric(metrics.get("memory_total_kib"));
        Double used = metric(metrics.get("memory_used_kib"));
        Double cpu = metric(metrics.get("cpu_percent"));
        repository.sample(frame.deviceId(), frame.bootId(),
                frame.snapshotSequence() == null ? frame.observedAt() : frame.snapshotSequence(),
                metric(traffic.get("in_bps")), metric(traffic.get("out_bps")),
                metric(traffic.get("allowed_pps")), metric(traffic.get("blocked_pps")),
                cpu != null && cpu <= 100 ? cpu : null,
                total != null && used != null && total > 0 && used <= total ? used / total * 100 : null, alerts);
        repository.prune(frame.deviceId());
    }

    @Override
    public void log(Command command, String status) {
        repository.log(command.deviceId(), command.commandId(), command.createdAt(), status,
                mapper.writeValueAsString(command));
    }

    @Override
    public List<HistoryPoint> history(String device, int minutes) {
        return repository.history(device, minutes, Math.max(1, minutes / 6));
    }

    @Override
    public List<Map<String, Object>> audit(String device, int minutes) {
        var type = new TypeReference<Map<String, Object>>() {};
        return repository.audit(device, minutes).stream().map(row -> mapper.readValue(row, type)).toList();
    }
}
