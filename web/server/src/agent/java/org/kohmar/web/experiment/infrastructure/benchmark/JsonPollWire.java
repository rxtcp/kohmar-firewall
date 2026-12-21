package org.kohmar.web.experiment.infrastructure.benchmark;

import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

final class JsonPollWire implements PollWire {
    private static final ObjectMapper JSON = new ObjectMapper();

    private final String id;

    JsonPollWire(String id) { this.id = id; }

    @Override public String adapter() { return id; }
    @Override public String route() {
        return switch (id) {
            case "T03" -> "/benchmark/v1/stream";
            case "T12" -> "uds";
            case "T14" -> "/benchmark/v1/long-poll";
            case "T15" -> "/benchmark/v1/sse/results";
            default -> "/device/v1/exchange";
        };
    }
    @Override public String media() { return "application/json"; }
    @Override public ObjectNode decode(byte[] input) { return Contract.parse(input); }
    @Override public byte[] encode(ObjectNode reply) { return JSON.writeValueAsBytes(reply); }
    @Override public int size(ObjectNode message) { return Contract.canonical(message).length; }
}
