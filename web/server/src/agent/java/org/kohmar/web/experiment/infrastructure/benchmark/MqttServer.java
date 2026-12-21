package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.IOException;
import java.util.ServiceLoader;
import javax.net.ssl.SSLContext;

public interface MqttServer extends AutoCloseable {
    static MqttServer load() {
        return ServiceLoader.load(MqttServer.class).findFirst().orElseThrow();
    }

    void probe();
    void start(PollServer handler, int port, String topic, int qos, SSLContext credentials) throws IOException;
    int port();
    boolean failed();
    @Override void close() throws IOException;
}
