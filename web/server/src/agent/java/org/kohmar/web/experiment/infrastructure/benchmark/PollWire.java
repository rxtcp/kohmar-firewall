package org.kohmar.web.experiment.infrastructure.benchmark;

import java.util.ServiceLoader;
import tools.jackson.databind.node.ObjectNode;

public interface PollWire {
    String adapter();
    String route();
    String media();
    ObjectNode decode(byte[] input);
    byte[] encode(ObjectNode reply);
    int size(ObjectNode message);

    static PollWire load(String adapter) {
        if (adapter.equals("T01") || adapter.equals("T03")) return new JsonPollWire(adapter);
        return ServiceLoader.load(PollWire.class).stream().map(ServiceLoader.Provider::get)
                .filter(wire -> wire.adapter().equals(adapter)).findFirst().orElseThrow();
    }
}
