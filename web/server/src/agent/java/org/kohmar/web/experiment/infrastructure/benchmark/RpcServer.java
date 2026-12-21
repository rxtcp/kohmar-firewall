package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.IOException;
import java.security.cert.Certificate;
import java.util.ServiceLoader;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.TrustManagerFactory;

public interface RpcServer extends AutoCloseable {
    static RpcServer load() {
        return ServiceLoader.load(RpcServer.class).findFirst().orElseThrow();
    }

    void probeUnix() throws IOException;
    void start(PollServer handler, String address, boolean unixSocket, Certificate client, KeyManagerFactory keys,
               TrustManagerFactory trust) throws IOException;
    int port();
    @Override void close() throws IOException;
}
