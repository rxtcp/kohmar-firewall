package org.kohmar.web.device.adapter.web;

import java.io.IOException;
import java.io.InputStream;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import org.kohmar.web.device.domain.CommandRequest;
import org.kohmar.web.device.domain.Telemetry;
import org.kohmar.web.shared.adapter.web.ApiInput;
import org.kohmar.web.shared.domain.Identifiers;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

final class DeviceProtocol {
    static final int VERSION = 1;
    static final int MAX_BYTES = 1024 * 1024;
    static final int MAX_BATCH = 64;

    private DeviceProtocol() {}

    static JsonNode read(ObjectMapper mapper, InputStream input) throws IOException {
        byte[] bytes = input.readNBytes(MAX_BYTES + 1);
        if (bytes.length > MAX_BYTES) {
            throw new ResponseStatusException(HttpStatus.PAYLOAD_TOO_LARGE, "Protocol body exceeds 1 MiB");
        }
        try {
            JsonNode json = mapper.readTree(bytes);
            if (json == null || !json.isObject()) throw invalid();
            return json;
        } catch (tools.jackson.core.JacksonException invalid) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid JSON");
        }
    }

    static CommandRequest command(ObjectMapper mapper, JsonNode message) {
        if (!Identifiers.uuid(message.path("command_id").asText()) || !message.path("type").isTextual()
                || !message.path("parameters").isObject() || message.path("parameters").toString().length() > ("policy_reorder".equals(message.path("type").asText()) ? 12288 : 8192))
            throw invalid();
        return mapper.convertValue(message, CommandRequest.class);
    }

    static Telemetry frame(ObjectMapper mapper, JsonNode message) {
        if (!message.path("version").isIntegralNumber() || message.path("version").intValue() != VERSION) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "Unsupported device protocol version");
        }
        if (!Identifiers.identifier(message.path("device_id").asText()) || !Identifiers.uuid(message.path("boot_id").asText())
                || !message.path("snapshot").isObject() || !message.path("capabilities").isArray()
                || !message.path("events").isArray() || message.path("events").size() > MAX_BATCH
                || !message.path("results").isArray() || message.path("results").size() > MAX_BATCH) {
            throw invalid();
        }
        timestamp(message.path("observed_at").asText());
        if (message.has("snapshot_sequence")) sequence(message.path("snapshot_sequence"));
        long previous = 0;
        for (JsonNode event : message.path("events")) {
            long sequence = sequence(event.path("sequence"));
            if (sequence <= previous || !event.path("type").isTextual()) throw invalid();
            timestamp(event.path("observed_at").asText());
            previous = sequence;
        }
        if (message.path("capabilities").valueStream().anyMatch(value -> !value.isTextual())
                || message.path("results").valueStream().anyMatch(value -> !value.isObject())) throw invalid();
        return mapper.convertValue(message, Telemetry.class);
    }

    static long sequence(JsonNode value) {
        if (value.isTextual() && value.asText().matches("[1-9][0-9]{0,18}")) {
            try {
                return Long.parseLong(value.asText());
            } catch (NumberFormatException ignored) {
                throw invalid();
            }
        }
        throw invalid();
    }

    static Instant timestamp(String value) {
        try {
            return Instant.parse(value);
        } catch (DateTimeParseException invalid) {
            throw invalid();
        }
    }

    static ResponseStatusException invalid() {
        return ApiInput.invalid();
    }
}
