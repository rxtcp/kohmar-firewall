package org.kohmar.web.device.infrastructure.persistence;

import java.util.List;
import java.util.Optional;
import org.jspecify.annotations.Nullable;
import org.kohmar.web.device.domain.HistoryPoint;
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
    @Modifying
    @Query("""
            INSERT INTO device_sample(device_id,boot_id,sequence,in_bps,out_bps,allowed_pps,blocked_pps,
                                      cpu_percent,memory_percent,alerts)
            VALUES (:device, CAST(:boot AS uuid), :sequence, :incoming, :outgoing, :allowed, :blocked, :cpu, :memory, :alerts)
            ON CONFLICT DO NOTHING
            """)
    int sample(String device, String boot, String sequence, @Nullable Double incoming, @Nullable Double outgoing,
               @Nullable Double allowed, @Nullable Double blocked, @Nullable Double cpu, @Nullable Double memory, int alerts);

    @Modifying
    @Query("DELETE FROM device_sample WHERE device_id=:device AND sampled_at < CURRENT_TIMESTAMP - interval '30 days'")
    int prune(String device);

    @Query("""
            SELECT CAST(EXTRACT(EPOCH FROM max(sampled_at))*1000 AS bigint) AS time, count(*) AS samples,
                   sum(alerts) AS alerts, avg(in_bps) AS in_bps, avg(out_bps) AS out_bps,
                   avg(allowed_pps) AS allowed_pps, avg(blocked_pps) AS blocked_pps,
                   avg(cpu_percent) AS cpu_percent, avg(memory_percent) AS memory_percent
            FROM device_sample WHERE device_id=:device
              AND sampled_at >= CURRENT_TIMESTAMP - make_interval(mins => :minutes)
            GROUP BY date_bin(make_interval(secs => :step), sampled_at, TIMESTAMPTZ 'epoch')
            ORDER BY max(sampled_at)
            """)
    List<HistoryPoint> history(String device, int minutes, int step);

    @Modifying
    @Query("""
            INSERT INTO device_audit(device_id,command_id,created_at,state,document)
            VALUES (:device,:command,:created,:status,CAST(:document AS json)) ON CONFLICT DO NOTHING
            """)
    int log(String device, String command, String created, String status, String document);

    @Query("""
            SELECT CAST(json_build_object('time', recorded_at, 'status', state, 'command', document) AS text)
            FROM device_audit WHERE device_id=:device
              AND recorded_at >= CURRENT_TIMESTAMP - make_interval(mins => :minutes)
            ORDER BY recorded_at DESC,command_id,created_at,state LIMIT 2000
            """)
    List<String> audit(String device, int minutes);
}
