package org.kohmar.web.device.domain;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.kohmar.web.shared.domain.Rejection;

final class CommandQueue {
    private final Map<String, Command> entries;

    CommandQueue(Map<String, Command> entries) {
        this.entries = entries;
    }

    Command enqueue(String device, String operator, CommandRequest request, Instant now) {
        var previous = entries.get(request.commandId());
        if (previous != null) {
            if (!previous.matches(operator, request))
                throw new Rejection(Rejection.Reason.CONFLICT, "Command id already has different data");
            return previous;
        }
        entries.values().removeIf(command -> command.removable(now));
        if (entries.size() >= 512)
            throw new Rejection(Rejection.Reason.CAPACITY, "Device command journal is full");
        var command = Command.queued(device, operator, request, now);
        entries.put(request.commandId(), command);
        return command;
    }

    List<Map<String, Object>> acknowledge(List<Map<String, Object>> results, Instant now) {
        for (var result : results) {
            String id = String.valueOf(result.get("command_id"));
            entries.computeIfPresent(id, (key, command) -> command.observe(result, now));
        }
        return results.stream().filter(result -> {
            var command = entries.get(result.get("command_id"));
            return command != null && result.equals(command.result());
        }).toList();
    }

    List<Command> deliver(Instant now, boolean available) {
        List<Command> next = new ArrayList<>(1);
        for (var entry : entries.entrySet()) {
            boolean send = available && next.isEmpty();
            var command = entry.getValue().forExchange(now, send);
            entry.setValue(command);
            if (send && command.deliverable()) next.add(command);
        }
        return next;
    }
}
