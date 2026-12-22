package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.IOException;
import java.util.ServiceLoader;
import javax.net.ssl.SSLContext;

public interface NatsServer extends AutoCloseable {
    static NatsServer load() {
        return ServiceLoader.load(NatsServer.class).findFirst().orElseThrow();
    }

    void probe();
    void start(PollServer handler, int port, String namespace, SSLContext credentials, boolean durable) throws IOException;
    int port();
    boolean failed();
    @Override void close() throws IOException;
}
