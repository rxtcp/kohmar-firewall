package org.kohmar.web.device.adapter.web;

import java.nio.file.Path;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.kohmar.web.PostgresTest;
import org.kohmar.web.device.application.DeviceOperations;
import org.kohmar.web.shared.domain.Rejection;
import org.springframework.beans.factory.annotation.Autowired;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class CommandQueueTest extends PostgresTest {
    private final ObjectMapper mapper = new ObjectMapper();
    private final String id = "57cd73cd-f24c-4c62-9aa4-d41bd1bc70fa";
    @Autowired DeviceOperations service;
    @Autowired ObjectMapper json;
    private DeviceClient devices;

    @BeforeEach
    void connect() {
        devices = new DeviceClient(service, json);
    }

    @Test
    void queuedCommandAndFinalResultSurviveRepeatedRequests() throws Exception {
        String device = "command-device";
        ObjectNode command = mapper.createObjectNode().put("command_id", id).put("type", "filter");
        command.putObject("parameters").put("enabled", true);
        var original = devices.enqueue(device, "operator", command);
        assertEquals(original, devices.enqueue(device, "operator", command));
        ObjectNode exchange = (ObjectNode) mapper.readTree(Path.of("../../contracts/v1/exchange.json").toFile());
        exchange.put("device_id", device);
        exchange.withArray("capabilities").add("commands");
        exchange.withObjectProperty("snapshot").put("command_journal_available", true);
        assertEquals(id, devices.exchange(exchange).at("/commands/0/command_id").asText());
        var changed = command.deepCopy().put("type", "correct");
        assertThrows(Rejection.class, () -> devices.enqueue(device, "operator", changed));
        exchange.withArray("results").addObject().put("command_id", id).put("status", "pending");
        assertEquals(0, devices.exchange(exchange).path("commands").size());
        assertEquals("pending", devices.view(device).path("commands").path(id).path("status").asText());
        exchange.withArray("results").removeAll().addObject().put("command_id", id).put("status", "applied");
        assertEquals("applied", devices.exchange(exchange).at("/result_ack/0/status").asText());
        assertEquals("applied", devices.enqueue(device, "operator", command).path("status").asText());
    }

    @Test
    void sendsStoredCommandsInArrivalOrder() throws Exception {
        String device = "ordered-commands";
        var command = mapper.createObjectNode().put("command_id", id).put("type", "filter");
        command.putObject("parameters").put("enabled", true);
        devices.enqueue(device, "operator", command);
        devices.enqueue(device, "operator", command.deepCopy().put("command_id", "00000000-0000-4000-8000-000000000001"));
        var exchange = (ObjectNode) mapper.readTree(Path.of("../../contracts/v1/exchange.json").toFile());
        exchange.put("device_id", device);
        exchange.withArray("capabilities").add("commands");
        exchange.withObjectProperty("snapshot").put("command_journal_available", true);
        assertEquals(id, devices.exchange(exchange).at("/commands/0/command_id").asText());
    }


    @Test
    void concurrentRequestsWithNullableRuleFieldsHaveOneResult() throws Exception {
        var request = mapper.createObjectNode().put("command_id", id).put("type", "policy_create");
        request.putObject("parameters").putObject("rule").putNull("source_port").put("priority", 9);
        try (var executor = java.util.concurrent.Executors.newVirtualThreadPerTaskExecutor()) {
            var first = executor.submit(() -> devices.enqueue("parallel", "operator", request));
            var retry = executor.submit(() -> devices.enqueue("parallel", "operator", request));
            assertEquals(first.get(), retry.get());
        }
        var commands = devices.view("parallel").path("commands");
        assertEquals(1, commands.size());
        assertEquals(request.path("parameters"), commands.path(id).path("parameters"));
    }
}
