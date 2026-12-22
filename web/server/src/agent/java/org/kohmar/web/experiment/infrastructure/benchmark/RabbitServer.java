package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.IOException;
import java.util.ServiceLoader;
import javax.net.ssl.SSLContext;

public interface RabbitServer extends AutoCloseable {
    static RabbitServer load() {
        return ServiceLoader.load(RabbitServer.class).findFirst().orElseThrow();
    }

    void probe();
    void start(PollServer handler, int port, String exchange, SSLContext credentials, boolean testRedelivery) throws IOException;
    int port();
    boolean failed();
    @Override void close() throws IOException;
}
