package org.kohmar.web.device.adapter.web;

import java.time.Instant;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicReference;
import org.jspecify.annotations.Nullable;
import org.kohmar.web.device.domain.DeviceState;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

@Component
final class FirewallLabStand {
    private static final org.slf4j.Logger LOG = LoggerFactory.getLogger(FirewallLabStand.class);

    private record Contact(String boot, String transport) {}

    private final String device;
    private final String stand;
    private final String build;
    private final String transport;
    private final boolean approved;
    private final AtomicReference<Contact> contact = new AtomicReference<>();

    FirewallLabStand(@Value("${kohmar.firewall-lab.device:}") String device,
                     @Value("${kohmar.firewall-lab.stand:}") String stand,
                     @Value("${kohmar.firewall-lab.build:}") String build,
                     @Value("${kohmar.firewall-lab.transport:T01}") String transport,
                     @Value("${kohmar.firewall-lab.approved:false}") boolean approved) {
        if (!device.isEmpty() && (!stand.matches("[A-Za-z0-9_-]{1,64}") || !build.matches("[a-f0-9]{64}")
                || !(transport.equals("T01") || transport.equals("T02"))))
            throw new IllegalArgumentException("Invalid Firewall lab registration");
        this.device = device;
        this.stand = stand;
        this.build = build;
        this.transport = transport;
        this.approved = approved;
    }

    void observe(String identifier, String wire, JsonNode frame, ObjectNode reply) {
        if (!device.equals(identifier)) return;
        String boot = frame.path("boot_id").asText();
        contact.set(new Contact(boot, wire));
        LOG.info("Firewall lab stand={} device={} transport={} boot={} sequence={} commands={} results={} result_ack={}",
                stand, device, wire, boot, frame.path("snapshot_sequence").asText(), ids(reply.path("commands")),
                ids(frame.path("results")), ids(reply.path("result_ack")));
    }

    ObjectNode view(String identifier, @Nullable DeviceState state, ObjectMapper json) {
        if (!device.equals(identifier)) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        if (state == null) throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE);
        var observed = contact.get();
        var snapshot = state.snapshot();
        String mode = snapshot == null ? "unknown" : Objects.toString(snapshot.get("mode"), "unknown");
        boolean trusted = observed != null && observed.boot().equals(state.bootId()) && state.online(Instant.now());
        String used = observed == null ? "" : observed.transport();
        boolean standby = mode.equals("stopped") && used.equals("T01");
        boolean ready = approved && trusted && (used.equals(transport) || standby)
                && (mode.equals("monitoring") || mode.equals("protection") || standby);
        return json.createObjectNode().put("stand", stand).put("device_id", device).put("build_sha256", build)
                .put("transport", transport).put("active_transport", used).put("mode", mode)
                .put("trusted", trusted).put("ready", ready);
    }

    private static java.util.List<String> ids(JsonNode items) {
        return items.valueStream().map(item -> item.path("command_id").asText())
                .filter(id -> id.matches("[a-f0-9-]{36}")).toList();
    }
}
