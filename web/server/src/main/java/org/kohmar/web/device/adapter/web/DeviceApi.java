package org.kohmar.web.device.adapter.web;

import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.Principal;
import java.time.Instant;
import java.util.Map;
import org.kohmar.web.device.application.DeviceOperations;
import org.kohmar.web.device.domain.Command;
import org.kohmar.web.device.domain.DeviceState;
import org.kohmar.web.shared.adapter.web.Access;
import org.springframework.http.HttpStatus;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

@RestController
class DeviceApi {
    private final Access access;
    private final DeviceOperations devices;
    private final ObjectMapper mapper;

    DeviceApi(Access access, DeviceOperations devices, ObjectMapper mapper) {
        this.access = access;
        this.devices = devices;
        this.mapper = mapper;
    }

    @PostMapping("/device/v1/exchange")
    JsonNode exchange(HttpServletRequest request) throws IOException {
        JsonNode frame = DeviceProtocol.read(mapper, request.getInputStream());
        String id = frame.path("device_id").asText();
        try {
            access.verifyDevice(id, request);
        } catch (GeneralSecurityException invalid) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Invalid device certificate");
        }
        return reply(mapper, devices.exchange(DeviceProtocol.frame(mapper, frame)));
    }

    static ObjectNode reply(ObjectMapper mapper, DeviceState.Receipt receipt) {
        ObjectNode response = mapper.valueToTree(receipt);
        if (receipt.resultAck().isEmpty()) response.remove("result_ack");
        return response.put("version", DeviceProtocol.VERSION);
    }

    @GetMapping("/api/session")
    Map<String, Object> session(Principal principal, CsrfToken csrf) {
        var account = access.account(principal.getName());
        return Map.of("user", principal.getName(), "operator", account.operator(), "devices", account.devices(),
                "csrf", csrf.getToken(), "csrf_header", csrf.getHeaderName());
    }

    @PostMapping("/api/devices/{device}/commands")
    Command enqueue(Principal principal, @PathVariable String device, HttpServletRequest request) throws IOException {
        access.browserDevice(principal.getName(), device);
        return devices.enqueue(device, principal.getName(), DeviceProtocol.command(mapper,
                DeviceProtocol.read(mapper, request.getInputStream())));
    }

    @GetMapping("/api/devices/{device}")
    JsonNode device(Principal principal, @PathVariable String device) throws IOException {
        access.browserDevice(principal.getName(), device);
        var state = devices.view(device);
        ObjectNode response = state.map(value -> (ObjectNode) mapper.valueToTree(value)).orElseGet(mapper::createObjectNode);
        response.remove("acknowledgements");
        return response.put("device_id", device).put("online", state.map(value -> value.online(Instant.now())).orElse(false));
    }
}
