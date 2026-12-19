package org.kohmar.web.device.domain;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CommandQueueTest {
    @Test
    void commandExpiredBeforeDeliveryIsNotSentToDevice() {
        var entries = new LinkedHashMap<String, Command>();
        var queue = new CommandQueue(entries);
        var now = Instant.parse("2026-01-01T00:00:00Z");
        var request = new CommandRequest("57cd73cd-f24c-4c62-9aa4-d41bd1bc70fa", "filter", Map.of("enabled", true));
        queue.enqueue("lab", "operator", request, now);
        assertTrue(queue.deliver(now, false).isEmpty());
        assertTrue(queue.deliver(now.plusSeconds(301), true).isEmpty());
        assertEquals("expired", entries.values().iterator().next().status());
    }
}
