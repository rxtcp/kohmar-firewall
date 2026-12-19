package org.kohmar.web.device.domain;

import java.util.Optional;

public interface DeviceStore {
    Optional<DeviceState> find(String device);
    DeviceState lock(String device);
    void save(String device, DeviceState state);
}
