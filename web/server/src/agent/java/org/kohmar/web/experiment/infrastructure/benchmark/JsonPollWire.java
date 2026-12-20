package org.kohmar.web.experiment.infrastructure.benchmark;

import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

final class JsonPollWire implements PollWire {
    private static final ObjectMapper JSON = new ObjectMapper();

    @Override public String adapter() { return "T01"; }
    @Override public String route() { return "/device/v1/exchange"; }
    @Override public String media() { return "application/json"; }
    @Override public ObjectNode decode(byte[] input) { return Contract.parse(input); }
    @Override public byte[] encode(ObjectNode reply) { return JSON.writeValueAsBytes(reply); }
    @Override public int size(ObjectNode message) { return Contract.canonical(message).length; }
}
