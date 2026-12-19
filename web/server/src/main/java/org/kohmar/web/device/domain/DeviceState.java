package org.kohmar.web.device.domain;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.jspecify.annotations.Nullable;
import org.kohmar.web.shared.domain.Rejection;

public record DeviceState(@Nullable String deviceId, @Nullable String bootId, @Nullable String lastContact,
                          @Nullable String observedAt, @Nullable String snapshotSequence,
                          @Nullable List<String> capabilities, @Nullable Map<String, Object> snapshot,
                          Map<String, Long> acknowledgements, List<Map<String, Object>> events,
                          Map<String, Command> commands) {
    private static final int RETAINED_EVENTS = 4096;
    private static final int RETAINED_BOOTS = 64;

    // Legacy documents may contain only a command queue, before the first exchange.
    public DeviceState {
        acknowledgements = acknowledgements == null ? new LinkedHashMap<>() : new LinkedHashMap<>(acknowledgements);
        events = events == null ? new ArrayList<>() : new ArrayList<>(events);
        commands = commands == null ? new LinkedHashMap<>() : new LinkedHashMap<>(commands);
    }

    public record Receipt(String bootId, String ackSequence, List<Command> commands,
                          List<Map<String, Object>> resultAck) {}
    public record Exchange(DeviceState state, Receipt receipt) {}

    public Command enqueue(String device, String operator, CommandRequest request, Instant now) {
        if (!commands.containsKey(request.commandId())) {
            boolean switching = request.type().equals("firewall_mode");
            if (switching) {
                if (!online(now) || bootId == null || !bootId.equals(request.parameters().get("boot_id"))
                        || capabilities == null || !capabilities.contains("firewall_mode")
                        || !capabilities.contains("commands") || snapshot == null
                        || !Boolean.TRUE.equals(snapshot.get("command_journal_available")))
                    throw new Rejection(Rejection.Reason.CONFLICT, "Обновите состояние устройства");
                if (request.parameters().size() > 2 && !capabilities.contains("mode_guard"))
                    throw new Rejection(Rejection.Reason.CONFLICT, "Обновите службу устройства");
                if ("stopped".equals(request.parameters().get("mode")) && !capabilities.contains("lifecycle"))
                    throw new Rejection(Rejection.Reason.CONFLICT, "Диспетчер запуска недоступен");
            } else if (snapshot != null && Boolean.FALSE.equals(snapshot.get("daemon_running"))) {
                throw new Rejection(Rejection.Reason.CONFLICT, "Сначала запустите службу устройства");
            }
            if (snapshot != null && snapshot.get("mode_guard") instanceof Map<?, ?> guard
                    && ("checking".equals(guard.get("phase")) || "restoring".equals(guard.get("phase"))
                    || "applying".equals(guard.get("phase"))))
                throw new Rejection(Rejection.Reason.CONFLICT, "Дождитесь проверки режима");
            for (Command command : commands.values()) {
                if ((switching || command.type().equals("firewall_mode")) && command.deliverable()
                        && Instant.parse(command.expiresAt()).isAfter(now))
                    throw new Rejection(Rejection.Reason.CONFLICT, "Дождитесь завершения предыдущей команды");
            }
        }
        return new CommandQueue(commands).enqueue(device, operator, request, now);
    }

    public boolean online(Instant now) {
        return lastContact != null && Instant.parse(lastContact).plusSeconds(10).isAfter(now);
    }

    public Exchange exchange(Telemetry frame, Instant now) {
        String boot = frame.bootId();
        long highWater = acknowledgements.getOrDefault(boot, 0L);
        long received = 0;
        for (var event : frame.events()) {
            received = Long.parseLong(String.valueOf(event.get("sequence")));
            if (received > highWater) {
                var entry = new LinkedHashMap<>(event);
                entry.put("boot_id", boot);
                events.add(entry);
            }
        }
        if (events.size() > RETAINED_EVENTS) events.subList(0, events.size() - RETAINED_EVENTS).clear();
        boolean current = frame.supersedes(this, received, highWater);
        acknowledgements.put(boot, Math.max(highWater, received));
        if (acknowledgements.size() > RETAINED_BOOTS)
            acknowledgements.remove(acknowledgements.keySet().iterator().next());
        var queue = new CommandQueue(commands);
        var results = queue.acknowledge(frame.results(), now);
        var delivery = queue.deliver(now, current && frame.acceptsCommands());
        var state = current ? new DeviceState(frame.deviceId(), boot, now.toString(), frame.observedAt(),
                frame.snapshotSequence(), frame.capabilities(), frame.snapshot(), acknowledgements, events, commands) : this;
        return new Exchange(state, new Receipt(boot, Long.toString(received), delivery, results));
    }
}
