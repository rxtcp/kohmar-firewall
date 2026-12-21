package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.IOException;
import java.util.List;
import java.util.ServiceLoader;

public interface ZmqServer extends AutoCloseable {
    static ZmqServer load() {
        return ServiceLoader.load(ZmqServer.class).findFirst().orElseThrow();
    }

    void probe();
    void start(PollServer handler, boolean testMissingRoute) throws IOException;
    int port();
    boolean failed();
    List<String> errors();
    @Override void close() throws IOException;
}
