package org.kohmar.web.device.domain;

import java.util.Map;
import java.util.Set;
import org.kohmar.web.shared.domain.Rejection;

public record CommandRequest(String commandId, String type, Map<String, Object> parameters) {
    private static final Set<String> TYPES = Set.of("policy_create", "policy_edit", "policy_remove",
            "policy_sync", "filter", "revoke", "correct", "settings", "tcp_start", "tcp_stop",
            "som_start", "som_stop", "som_cell", "training_cancel");

    public CommandRequest {
        if (!TYPES.contains(type)) throw new Rejection(Rejection.Reason.INVALID, "Unsupported command");
    }
}
