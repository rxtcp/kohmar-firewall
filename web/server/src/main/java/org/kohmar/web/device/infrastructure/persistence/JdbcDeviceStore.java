package org.kohmar.web.device.infrastructure.persistence;

import java.util.Optional;
import org.kohmar.web.device.domain.DeviceState;
import org.kohmar.web.device.domain.DeviceStore;
import org.springframework.stereotype.Repository;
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
}
