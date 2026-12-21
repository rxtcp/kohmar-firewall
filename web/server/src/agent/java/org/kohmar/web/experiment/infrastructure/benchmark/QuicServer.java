package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ServiceLoader;

public interface QuicServer extends AutoCloseable {
    static QuicServer load() {
        return ServiceLoader.load(QuicServer.class).findFirst().orElseThrow();
    }

    void probe(Path library) throws IOException;
    void start(PollServer handler) throws IOException;
    int port();
    boolean failed();
    @Override void close() throws IOException;
}
