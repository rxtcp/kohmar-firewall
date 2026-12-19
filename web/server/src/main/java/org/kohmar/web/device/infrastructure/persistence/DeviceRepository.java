package org.kohmar.web.device.infrastructure.persistence;

import java.util.Optional;
import org.springframework.data.annotation.Id;
import org.springframework.data.jdbc.repository.query.Modifying;
import org.springframework.data.jdbc.repository.query.Query;
import org.springframework.data.relational.core.mapping.Table;
import org.springframework.data.repository.Repository;

interface DeviceRepository extends Repository<DeviceRepository.State, String> {
    @Table("device_state")
    record State(@Id String deviceId, String document) {}

    @Query("SELECT CAST(document AS text) FROM device_state WHERE device_id = :device")
    Optional<String> findState(String device);

    @Query("SELECT CAST(document AS text) FROM device_state WHERE device_id = :device FOR UPDATE")
    String lockState(String device);

    @Modifying
    @Query("""
            INSERT INTO device_state (device_id, document) VALUES (:device, CAST(:document AS json))
            ON CONFLICT (device_id) DO NOTHING
            """)
    int insertIfAbsent(String device, String document);

    @Modifying
    @Query("UPDATE device_state SET document = CAST(:document AS json) WHERE device_id = :device")
    int saveState(String device, String document);
}
