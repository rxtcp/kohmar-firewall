package org.kohmar.web.device.adapter.web;

import java.nio.file.Path;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.kohmar.web.PostgresTest;
import org.kohmar.web.device.application.DeviceOperations;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class DeviceProtocolTest extends PostgresTest {
    private final ObjectMapper mapper = new ObjectMapper();
    @Autowired DeviceOperations service;
    @Autowired ObjectMapper json;
    private DeviceClient devices;

    @BeforeEach
    void connect() {
        devices = new DeviceClient(service, json);
    }

    @Test
    void concurrentReplayKeepsOneAlertAndItsConfirmedRule() throws Exception {
        var reply = mapper.readTree(Path.of("../../contracts/v1/reply.json").toFile());
        var first = mapper.readTree(Path.of("../../contracts/v1/exchange.json").toFile());
        var second = first.deepCopy();
        try (var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            var original = executor.submit(() -> devices.exchange(first));
            var replay = executor.submit(() -> devices.exchange(second));
            assertEquals(reply, original.get(10, TimeUnit.SECONDS));
            assertEquals(reply, replay.get(10, TimeUnit.SECONDS));
        }
        var events = devices.view("lab").path("events");
        assertEquals(3, events.size());
        assertEquals(events.get(0).path("alert_id"), events.get(1).path("alert_id"));
        assertEquals(events.get(1).path("rule_id"), events.get(2).path("rule_id"));
        assertEquals("applied", events.get(2).path("status").asText());
    }

    @Test
    void unsupportedVersionDoesNotChangeTheSnapshot() throws Exception {
        var request = (ObjectNode) mapper.readTree(Path.of("../../contracts/v1/exchange.json").toFile());
        request.put("device_id", "bad-version");
        request.put("version", 2);
        var error = assertThrows(ResponseStatusException.class, () -> devices.exchange(request));
        assertEquals(422, error.getStatusCode().value());
        assertEquals(false, devices.view("bad-version").has("last_contact"));
    }
}
