package org.kohmar.web.device.adapter.web;

import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.Map;
import java.util.Set;
import org.kohmar.web.device.application.DeviceOperations;
import org.kohmar.web.device.domain.Command;
import org.kohmar.web.device.domain.DeviceState;
import org.kohmar.web.shared.adapter.web.Access;
import org.kohmar.web.shared.adapter.web.BrowserUser;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.HttpStatus;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

@RestController
class DeviceApi {
    private final Access access;
    private final DeviceOperations devices;
    private final ObjectMapper mapper;

    private final DeviceUpdates updates;
    private final ObjectProvider<DeviceProtobuf> protobuf;
    private final FirewallLabStand firewallLab;

    DeviceApi(Access access, DeviceOperations devices, ObjectMapper mapper, DeviceUpdates updates,
              ObjectProvider<DeviceProtobuf> protobuf, FirewallLabStand firewallLab) {
        this.updates = updates;
        this.access = access;
        this.devices = devices;
        this.mapper = mapper;
        this.protobuf = protobuf;
        this.firewallLab = firewallLab;
    }

    @PostMapping("/device/v1/exchange")
    JsonNode exchange(HttpServletRequest request) throws IOException {
        return exchange(request, DeviceProtocol.read(mapper, request.getInputStream()), "T01");
    }

    @PostMapping(path = "/device/v1/exchange", consumes = DeviceProtobuf.MEDIA_TYPE, produces = DeviceProtobuf.MEDIA_TYPE)
    byte[] exchangeProtobuf(HttpServletRequest request) throws IOException {
        var wire = protobuf.getIfAvailable();
        if (wire == null) throw new ResponseStatusException(HttpStatus.UNSUPPORTED_MEDIA_TYPE);
        return wire.encode(exchange(request, wire.read(request.getInputStream()), "T02"));
    }

    private ObjectNode exchange(HttpServletRequest request, JsonNode frame, String wire) {
        String id = frame.path("device_id").asText();
        try {
            access.verifyDevice(id, request);
        } catch (GeneralSecurityException invalid) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Invalid device certificate");
        }
        var receipt = devices.exchange(DeviceProtocol.frame(mapper, frame));
        updates.changed(id);
        var response = reply(mapper, receipt);
        firewallLab.observe(id, wire, frame, response);
        return response;
    }

    @GetMapping("/api/devices/{device}/firewall-stand")
    JsonNode firewallStand(@BrowserUser String user, @PathVariable String device) {
        access.browserDevice(user, device);
        return firewallLab.view(device, devices.view(device).orElse(null), mapper);
    }

    static ObjectNode reply(ObjectMapper mapper, DeviceState.Receipt receipt) {
        ObjectNode response = mapper.valueToTree(receipt);
        if (receipt.resultAck().isEmpty()) response.remove("result_ack");
        return response.put("version", DeviceProtocol.VERSION);
    }

    @GetMapping("/api/session")
    Map<String, Object> session(@BrowserUser String user, CsrfToken csrf) {
        var account = access.account(user);
        return Map.of("user", user, "operator", account.operator(), "administrator", account.administrator(),
                "devices", account.devices(),
                "csrf", csrf.getToken(), "csrf_header", csrf.getHeaderName());
    }

    @PostMapping("/api/devices/{device}/commands")
    Command enqueue(@BrowserUser String user, @PathVariable String device, HttpServletRequest request) throws IOException {
        access.browserDevice(user, device);
        var command = devices.enqueue(device, user, DeviceProtocol.command(mapper,
                DeviceProtocol.read(mapper, request.getInputStream())));
        updates.changed(device);
        return command;
    }

    @GetMapping(path = "/api/devices/{device}/stream", produces = "text/event-stream")
    SseEmitter stream(@BrowserUser String user, @PathVariable String device) {
        access.browserDevice(user, device);
        return updates.open(device);
    }

    @GetMapping("/api/devices/{device}/history")
    Map<String, Object> history(@BrowserUser String user, @PathVariable String device, @RequestParam int minutes) {
        access.browserDevice(user, device);
        if (!Set.of(1, 5, 60, 1440, 10080, 43200).contains(minutes))
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid interval");
        return Map.of("points", devices.history(device, minutes));
    }

    @GetMapping("/api/devices/{device}/audit")
    Map<String, Object> audit(@BrowserUser String user, @PathVariable String device, @RequestParam int minutes) {
        access.browserDevice(user, device);
        if (!access.account(user).administrator()) throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        if (minutes < 1 || minutes > 43200) throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        return Map.of("entries", devices.audit(device, minutes));
    }

    @GetMapping("/api/devices/{device}")
    JsonNode device(@BrowserUser String user, @PathVariable String device) throws IOException {
        access.browserDevice(user, device);
        var state = devices.view(device);
        ObjectNode response = state.map(value -> (ObjectNode) mapper.valueToTree(value)).orElseGet(mapper::createObjectNode);
        response.remove("acknowledgements");
        return response.put("device_id", device).put("online", state.map(value -> value.online(Instant.now())).orElse(false));
    }
}
