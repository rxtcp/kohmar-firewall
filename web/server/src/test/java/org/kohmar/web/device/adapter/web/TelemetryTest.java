package org.kohmar.web.device.adapter.web;

import java.nio.file.Path;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.kohmar.web.PostgresTest;
import org.kohmar.web.device.application.DeviceOperations;
import org.springframework.beans.factory.annotation.Autowired;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TelemetryTest extends PostgresTest {
    @Autowired DeviceOperations service;
    @Autowired ObjectMapper json;
    private DeviceClient devices;

    @BeforeEach
    void connect() {
        devices = new DeviceClient(service, json);
    }
    @Autowired ObjectMapper mapper;

    private ObjectNode frame(String id) {
        return ((ObjectNode) mapper.readTree(Path.of("../../contracts/v1/exchange.json").toFile())).put("device_id", id);
    }

    @Test
    void retriesDoNotDuplicateHistoryOrAudit() {
        var frame = frame("chart").put("snapshot_sequence", "7");
        var metrics = frame.withObjectProperty("snapshot").putObject("metrics");
        metrics.put("memory_total_kib","500").put("memory_used_kib","300");
        metrics.putObject("traffic").put("in_bps", 456);
        devices.exchange(frame);
        devices.exchange(frame);
        var command = mapper.createObjectNode().put("command_id", UUID.randomUUID().toString()).put("type", "policy_sync");
        command.putObject("parameters");
        devices.enqueue("chart","operator",command);
        devices.enqueue("chart","operator",command);
        var points = service.history("chart", 5);
        assertEquals(1, points.size());
        var point = mapper.valueToTree(points.getFirst());
        assertEquals(456,point.path("in_bps").asInt());
        assertEquals(60,point.path("memory_percent").asInt());
        assertEquals(1,point.path("samples").asInt());
        assertEquals(1,service.audit("chart",5).size());
        assertTrue(service.audit("another",5).isEmpty());
    }

    @Test
    void restoredModeIsRecordedOnceAndBadMetricsStayUnknown() {
        var frame = frame("restore").put("snapshot_sequence", "1");
        frame.withArray("capabilities").add("commands").add("firewall_mode").add("mode_guard");
        var snapshot = frame.withObjectProperty("snapshot").put("command_journal_available", true);
        snapshot.putObject("metrics").put("cpu_percent", 101).put("memory_total_kib", "invalid");
        devices.exchange(frame);
        var id = UUID.randomUUID().toString();
        var command = mapper.createObjectNode().put("command_id", id).put("type", "firewall_mode");
        command.putObject("parameters").put("boot_id", frame.path("boot_id").asText())
                .put("mode","monitoring").put("duration_seconds",300);
        devices.enqueue("restore","operator",command);
        devices.exchange(frame.put("snapshot_sequence", "2"));
        frame.withArray("results").addObject().put("command_id",id).put("status","applied");
        devices.exchange(frame.put("snapshot_sequence", "3"));
        snapshot.putObject("mode_guard").put("command_id",id).put("phase","restored");
        devices.exchange(frame.put("snapshot_sequence", "4"));
        devices.exchange(frame.put("snapshot_sequence", "5"));
        assertEquals(java.util.List.of("restored", "applied", "delivered", "queued"),
                service.audit("restore",5).stream().map(row -> row.get("status")).toList());
        assertTrue(service.history("restore",60).stream().allMatch(row -> row.cpuPercent() == null
                && row.memoryPercent() == null));
    }

    @Test
    void telemetryOnlyAndUnavailableJournalDoNotConsumeCommands() {
        var frame = frame("telemetry");
        var id = UUID.randomUUID().toString();
        var command = mapper.createObjectNode().put("command_id", id).put("type", "policy_sync");
        command.putObject("parameters");
        devices.enqueue("telemetry", "operator", command);
        assertTrue(devices.exchange(frame).path("commands").isEmpty());
        frame.withArray("capabilities").add("commands");
        frame.withObjectProperty("snapshot").put("command_journal_available", false);
        assertTrue(devices.exchange(frame).path("commands").isEmpty());
        assertEquals("queued", devices.view("telemetry").path("commands").path(id).path("status").asText());
        frame.withObjectProperty("snapshot").put("command_journal_available", true);
        assertEquals(id, devices.exchange(frame).at("/commands/0/command_id").asText());
        frame.withArray("capabilities").removeAll();
        frame.withArray("results").addObject().put("command_id", id).put("status", "applied");
        assertEquals(id, devices.exchange(frame).at("/result_ack/0/command_id").asText());
    }

    @Test
    void oldFrameAndPreviousBootCannotRollBackSnapshotOrContact() {
        var frame = frame("ordered").put("snapshot_sequence", "2");
        devices.exchange(frame);
        var original = devices.view("ordered");
        var older = frame.deepCopy().put("snapshot_sequence", "1");
        older.withObjectProperty("snapshot").put("capture_active", false);
        older.withArray("events").removeAll();
        assertEquals("0", devices.exchange(older).path("ack_sequence").asText());
        assertEquals(original, devices.view("ordered"));
        var next = older.deepCopy().put("snapshot_sequence", "3");
        devices.exchange(next);
        assertEquals(false, devices.view("ordered").at("/snapshot/capture_active").asBoolean());
        var reboot = frame.deepCopy().put("boot_id", UUID.randomUUID().toString()).put("snapshot_sequence", "1");
        devices.exchange(reboot);
        var current = devices.view("ordered");
        assertEquals(reboot.path("boot_id"), current.path("boot_id"));
        assertEquals("3", devices.exchange(frame).path("ack_sequence").asText());
        assertEquals(current, devices.view("ordered"));
    }

    @Test
    void legacyReplayWithEarlierEventsDoesNotReplaceCurrentSnapshot() {
        var frame = frame("legacy");
        devices.exchange(frame);
        frame.withArray("events").remove(2);
        frame.withObjectProperty("snapshot").put("capture_active", false);
        assertEquals("2", devices.exchange(frame).path("ack_sequence").asText());
        assertTrue(devices.view("legacy").at("/snapshot/capture_active").asBoolean());
    }
}
