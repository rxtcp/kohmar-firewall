package org.kohmar.web.experiment.infrastructure.benchmark;

import java.util.ServiceLoader;
import tools.jackson.databind.node.ObjectNode;

public interface PollWire {
    String adapter();
    default PollWire forAdapter(String id) {
        if (!adapter().equals(id)) throw new IllegalArgumentException("adapter");
        return this;
    }
    String route();
    String media();
    ObjectNode decode(byte[] input);
    byte[] encode(ObjectNode reply);
    int size(ObjectNode message);

    static PollWire load(String adapter) {
        if (adapter.equals("T05") || adapter.equals("T13") || adapter.equals("T17")) RpcServer.load();
        if (adapter.equals("T10")) MqttServer.load().probe();
        if (adapter.equals("T18")) ZmqServer.load();
        if (adapter.equals("T19")) QuicServer.load();
        if (adapter.equals("T20")) RabbitServer.load().probe();
        if (adapter.equals("T21")) KafkaServer.load().probe();
        if (adapter.equals("T22")) NatsServer.load().probe();
        if (adapter.equals("T01") || adapter.equals("T03") || adapter.equals("T12") || adapter.equals("T14") || adapter.equals("T15")) return new JsonPollWire(adapter);
        return ServiceLoader.load(PollWire.class).stream().map(ServiceLoader.Provider::get)
                .findFirst().orElseThrow().forAdapter(adapter);
    }
}
