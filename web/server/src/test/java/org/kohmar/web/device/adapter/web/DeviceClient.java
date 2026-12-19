package org.kohmar.web.device.adapter.web;

import org.kohmar.web.device.application.DeviceOperations;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

record DeviceClient(DeviceOperations service, ObjectMapper mapper) {
    ObjectNode exchange(JsonNode request) {
        return DeviceApi.reply(mapper, service.exchange(DeviceProtocol.frame(mapper, request)));
    }

    ObjectNode enqueue(String device, String user, JsonNode command) {
        return mapper.valueToTree(service.enqueue(device, user, DeviceProtocol.command(mapper, command)));
    }

    ObjectNode view(String device) {
        return service.view(device).map(value -> (ObjectNode) mapper.valueToTree(value)).orElseGet(mapper::createObjectNode);
    }
}
