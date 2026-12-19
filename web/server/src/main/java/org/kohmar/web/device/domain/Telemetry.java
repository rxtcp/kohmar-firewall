package org.kohmar.web.device.domain;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.jspecify.annotations.Nullable;

public record Telemetry(String deviceId, String bootId, String observedAt, @Nullable String snapshotSequence,
                        List<String> capabilities, Map<String, Object> snapshot, List<Map<String, Object>> events,
                        List<Map<String, Object>> results) {
    public boolean acceptsCommands() {
        return capabilities.contains("commands") && Boolean.TRUE.equals(snapshot.get("command_journal_available"));
    }

    boolean supersedes(DeviceState previous, long received, long highWater) {
        if (previous.bootId() == null) return true;
        if (!bootId.equals(previous.bootId())) return !previous.acknowledgements().containsKey(bootId);
        String last = previous.snapshotSequence();
        if (snapshotSequence != null) return last == null || Long.parseLong(snapshotSequence) > Long.parseLong(last);
        if (last != null || (received > 0 && received < highWater)) return false;
        String observed = previous.observedAt();
        return observed == null || !Instant.parse(observedAt).isBefore(Instant.parse(observed));
    }
}
