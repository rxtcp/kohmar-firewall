package org.kohmar.web.device.domain;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Set;
import org.jspecify.annotations.Nullable;

public record Command(String commandId, String deviceId, String operator, String type, String createdAt,
                      String expiresAt, String status, Map<String, Object> parameters, @Nullable String observedAt,
                      @Nullable Map<String, Object> result, @Nullable String detail) {
    private static final Set<String> FINAL = Set.of("applied", "rejected", "expired");

    static Command queued(String device, String operator, CommandRequest request, Instant now) {
        return new Command(request.commandId(), device, operator, request.type(), now.toString(),
                now.plus(Duration.ofMinutes(5)).toString(), "queued", request.parameters(), null, null, null);
    }

    boolean matches(String user, CommandRequest request) {
        return operator.equals(user) && type.equals(request.type()) && parameters.equals(request.parameters());
    }

    boolean removable(Instant now) {
        return FINAL.contains(status) && Instant.parse(expiresAt).plus(Duration.ofDays(1)).isBefore(now);
    }

    boolean deliverable() {
        return status.equals("queued") || status.equals("delivered");
    }

    Command forExchange(Instant now, boolean send) {
        if (!deliverable()) return this;
        if (Instant.parse(expiresAt).isAfter(now)) return send ? transition("delivered", null) : this;
        return status.equals("queued") ? transition("expired", null)
                : transition("pending", "Delivery outcome is unknown");
    }

    private Command transition(String next, @Nullable String message) {
        return new Command(commandId, deviceId, operator, type, createdAt, expiresAt, next, parameters,
                observedAt, result, message);
    }

    Command observe(Map<String, Object> outcome, Instant now) {
        String next = String.valueOf(outcome.get("status"));
        if (!(status.equals("delivered") || status.equals("pending")) ||
                !(next.equals("pending") || FINAL.contains(next))) return this;
        return new Command(commandId, deviceId, operator, type, createdAt, expiresAt, next, parameters,
                now.toString(), outcome, null);
    }
}
