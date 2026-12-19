package org.kohmar.web.device.domain;

import java.util.Map;
import java.util.Set;
import org.kohmar.web.shared.domain.Rejection;

public record CommandRequest(String commandId, String type, Map<String, Object> parameters) {
    private static final Set<String> TYPES = Set.of("policy_create", "policy_edit", "policy_remove", "policy_reorder",
            "policy_sync", "filter", "revoke", "confirm_alert", "correct", "settings", "tcp_start", "tcp_stop",
            "som_start", "som_stop", "som_cell", "training_cancel", "firewall_mode");

    private static final Set<String> MODES = Set.of("protection", "monitoring", "stopped");

    public CommandRequest {
        if (!TYPES.contains(type)) throw new Rejection(Rejection.Reason.INVALID, "Unsupported command");
        if (type.equals("firewall_mode") && (!Set.of("boot_id", "mode", "reason", "trial", "duration_seconds").containsAll(parameters.keySet())
                || (parameters.containsKey("reason") && (!(parameters.get("reason") instanceof String note)
                        || note.length() > 200))
                || (parameters.containsKey("trial") && (!Boolean.TRUE.equals(parameters.get("trial"))
                        || !"protection".equals(parameters.get("mode"))))
                || (parameters.containsKey("duration_seconds") && (!"monitoring".equals(parameters.get("mode"))
                        || !(parameters.get("duration_seconds") instanceof Integer seconds)
                        || (seconds != 300 && seconds != 1800)))
                || !(parameters.get("mode") instanceof String mode) || !MODES.contains(mode)
                || !(parameters.get("boot_id") instanceof String)))
            throw new Rejection(Rejection.Reason.INVALID, "Invalid firewall mode or boot ID");
    }
}
