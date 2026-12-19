package org.kohmar.web.device.domain;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.kohmar.web.shared.domain.Rejection;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class FirewallModeTest {
    private static final Instant NOW = Instant.parse("2026-01-01T00:00:00Z");
    private static final String BOOT = "50453fd3-89b1-438b-91a6-f0632d3102d8";

    private static CommandRequest mode(String id, String target) {
        return new CommandRequest(id, "firewall_mode", Map.of("mode", target, "boot_id", BOOT));
    }

    private static DeviceState device(boolean running) {
        return new DeviceState("lab", BOOT, NOW.toString(), NOW.toString(), "1",
                List.of("commands", "firewall_mode", "lifecycle"),
                Map.of("command_journal_available", true, "daemon_running", running), Map.of(), List.of(), Map.of());
    }

    @Test
    void guardParametersAreBoundToTheTargetMode() {
        new CommandRequest("trial", "firewall_mode", Map.of("mode", "protection", "boot_id", BOOT, "trial", true));
        new CommandRequest("pause", "firewall_mode", Map.of("mode", "monitoring", "boot_id", BOOT,
                "duration_seconds", 300, "reason", "maintenance"));
        assertThrows(Rejection.class, () -> new CommandRequest("bad", "firewall_mode",
                Map.of("mode", "stopped", "boot_id", BOOT, "trial", true)));
        assertThrows(Rejection.class, () -> new CommandRequest("bad", "firewall_mode",
                Map.of("mode", "monitoring", "boot_id", BOOT, "duration_seconds", -1)));
    }

    @Test
    void stopIsBoundToOneLiveSessionAndCanBeRetried() {
        var request = mode("stop", "stopped");
        var state = device(true);
        var original = state.enqueue("lab", "operator", request, NOW);
        assertEquals(original, state.enqueue("lab", "operator", request, NOW));
        assertThrows(Rejection.class, () -> state.enqueue("lab", "operator", mode("other", "monitoring"), NOW));
        assertThrows(Rejection.class, () -> device(true).enqueue("lab", "operator", request, NOW.plusSeconds(12)));
        assertThrows(Rejection.class, () -> device(true).enqueue("lab", "operator",
                new CommandRequest("stale", "firewall_mode", Map.of("mode", "stopped", "boot_id", "old")), NOW));
        assertThrows(Rejection.class, () -> mode("bad", "other"));
    }

    @Test
    void stopNeedsSupervisorAndReadyJournalAndActivationAcceptsOnlyModeAndBootId() {
        var request = mode("stop", "stopped");
        var standalone = new DeviceState("lab", BOOT, NOW.toString(), NOW.toString(), "1",
                List.of("commands", "firewall_mode"), device(true).snapshot(), Map.of(), List.of(), Map.of());
        assertThrows(Rejection.class, () -> standalone.enqueue("lab", "operator", request, NOW));
        assertEquals("queued", standalone.enqueue("lab", "operator", mode("on", "protection"), NOW).status());
        var busy = new DeviceState("lab", BOOT, NOW.toString(), NOW.toString(), "1",
                device(true).capabilities(), Map.of("command_journal_available", false), Map.of(), List.of(), Map.of());
        assertThrows(Rejection.class, () -> busy.enqueue("lab", "operator", request, NOW));
        assertThrows(Rejection.class, () -> new CommandRequest("missing", "firewall_mode", Map.of("mode", "stopped")));
        assertThrows(Rejection.class, () -> new CommandRequest("wrong", "firewall_mode",
                Map.of("mode", 1, "boot_id", BOOT)));
        assertThrows(Rejection.class, () -> new CommandRequest("extra", "firewall_mode",
                Map.of("mode", "protection", "boot_id", BOOT, "path", "custom")));
        assertThrows(Rejection.class, () -> new CommandRequest("wrong", "firewall_mode",
                Map.of("mode", "monitoring", "boot_id", false)));
    }

    @Test
    void policyChangesAndModeSwitchesCannotOvertakeOneAnother() {
        var sync = new CommandRequest("edit", "policy_sync", Map.of());
        var state = device(true);
        var request = mode("stop", "stopped");
        state.enqueue("lab", "operator", sync, NOW);
        assertThrows(Rejection.class, () -> state.enqueue("lab", "operator", request, NOW));
        var switching = device(true);
        switching.enqueue("lab", "operator", request, NOW);
        assertThrows(Rejection.class, () -> switching.enqueue("lab", "operator", sync, NOW));
    }

    @Test
    void standbyCanStartMonitoringButCannotChangePolicy() {
        var state = device(false);
        var sync = new CommandRequest("edit", "policy_sync", Map.of());
        assertThrows(Rejection.class, () -> state.enqueue("lab", "operator", sync, NOW));
        var request = mode("resume", "monitoring");
        assertEquals("queued", state.enqueue("lab", "operator", request, NOW).status());
    }
}
