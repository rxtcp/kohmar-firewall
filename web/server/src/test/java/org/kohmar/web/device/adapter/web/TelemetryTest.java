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
