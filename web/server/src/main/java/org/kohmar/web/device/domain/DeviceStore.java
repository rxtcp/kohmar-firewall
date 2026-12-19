package org.kohmar.web.device.domain;

import java.util.List;
import java.util.Map;
import java.util.Optional;

public interface DeviceStore {
    Optional<DeviceState> find(String device);
    DeviceState lock(String device);
    void record(Telemetry frame, long previousSequence);
    void log(Command command, String status);
    void save(String device, DeviceState state);
    List<HistoryPoint> history(String device, int minutes);
    List<Map<String, Object>> audit(String device, int minutes);
}
