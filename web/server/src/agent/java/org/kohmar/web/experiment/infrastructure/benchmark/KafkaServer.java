package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.IOException;
import java.util.ServiceLoader;

public interface KafkaServer extends AutoCloseable {
    static KafkaServer load() {
        return ServiceLoader.load(KafkaServer.class).findFirst().orElseThrow();
    }

    void probe();
    void start(PollServer handler, int port, String namespace) throws IOException;
    int port();
    boolean failed();
    @Override void close() throws IOException;
}
