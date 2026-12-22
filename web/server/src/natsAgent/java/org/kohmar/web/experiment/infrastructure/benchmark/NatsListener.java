package org.kohmar.web.experiment.infrastructure.benchmark;

import io.nats.client.Connection;
import io.nats.client.JetStream;
import io.nats.client.JetStreamApiException;
import io.nats.client.JetStreamOptions;
import io.nats.client.Message;
import io.nats.client.Nats;
import io.nats.client.Options;
import io.nats.client.PublishOptions;
import io.nats.client.PullSubscribeOptions;
import io.nats.client.Subscription;
import io.nats.client.api.AckPolicy;
import io.nats.client.api.ConsumerConfiguration;
import io.nats.client.api.DiscardPolicy;
import io.nats.client.api.RetentionPolicy;
import io.nats.client.api.StorageType;
import io.nats.client.api.StreamConfiguration;
import io.nats.client.impl.Headers;
import java.io.IOException;
import java.time.Duration;
import java.util.concurrent.TimeoutException;
import javax.net.ssl.SSLContext;
import org.jspecify.annotations.Nullable;
import tools.jackson.databind.node.JsonNodeFactory;

public final class NatsListener implements NatsServer {
    private static final String REQUESTS = "REQUESTS";
    private static final String RESPONSES = "RESPONSES";
    private static final String MARKER = "Snapshot";
    private static final int BODY_LIMIT = 1024 * 1024;
    private static final Duration IO = Duration.ofSeconds(4);
    private @Nullable Connection connection;
    private @Nullable Thread worker;
    private volatile boolean closed;
    private volatile boolean failed;
    private int port;

    @Override public void probe() {
        if (!"2.27.0".equals(Nats.CLIENT_VERSION)) throw new IllegalStateException("nats_version");
    }

    @Override public int port() { return port; }
    @Override public boolean failed() { return failed; }

    private static StreamConfiguration stream(String name, String subject) {
        return StreamConfiguration.builder().name(name).subjects(subject).storageType(StorageType.File)
                .retentionPolicy(RetentionPolicy.WorkQueue).discardPolicy(DiscardPolicy.New)
                .replicas(1).maxMessages(512).maxBytes(64L * 1024 * 1024).maximumMessageSize(BODY_LIMIT + 4096).build();
    }

    private static ConsumerConfiguration consumer(String name, String subject) {
        return ConsumerConfiguration.builder().durable(name).filterSubject(subject).ackPolicy(AckPolicy.Explicit)
                .maxAckPending(1).ackWait(Duration.ofSeconds(6)).maxDeliver(4).build();
    }

    @Override public void start(PollServer handler, int listenPort, String namespace, SSLContext credentials, boolean durable)
            throws IOException {
        probe();
        port = listenPort;
        String request = namespace + ".request";
        String response = namespace + ".response";
        try {
            var client = Nats.connect(Options.builder().server("tls://localhost:" + port).tlsFirst()
                    .tlsVerifyHostname(true).sslContext(credentials).connectionTimeout(IO)
                    .maxReconnects(20).reconnectBufferSize(0).reconnectWait(Duration.ofMillis(100))
                    .ignoreDiscoveredServers().build());
            connection = client;
            if (durable) {
                var management = client.jetStreamManagement();
                management.addStream(stream(REQUESTS, request));
                management.addStream(stream(RESPONSES, response));
                management.createConsumer(REQUESTS, consumer("JAVA", request));
                management.createConsumer(RESPONSES, consumer("CPP", response));
                var jet = client.jetStream(JetStreamOptions.builder().requestTimeout(IO).build());
                var subscription = jet.subscribe(request, PullSubscribeOptions.bind(REQUESTS, "JAVA"));
                worker = Thread.ofPlatform().daemon().name("benchmark-jetstream").start(() -> {
                    try {
                        while (!closed && !failed) {
                            for (var message : subscription.fetch(1, Duration.ofMillis(150))) {
                                handle(handler, client, jet, response, message);
                            }
                        }
                    } catch (RuntimeException stopped) {
                        if (!closed) failed = true;
                    }
                });
            } else {
                Subscription subscription = client.subscribe(request);
                subscription.setPendingLimits(512, 64L * 1024 * 1024);
                client.flush(IO);
                worker = Thread.ofPlatform().daemon().name("benchmark-nats").start(() -> {
                    try {
                        while (!closed && !failed) {
                            var message = subscription.nextMessage(Duration.ofMillis(150));
                            if (message != null) handle(handler, client, null, response, message);
                        }
                    } catch (InterruptedException stopped) {
                        Thread.currentThread().interrupt();
                        if (!closed) failed = true;
                    }
                });
            }
        } catch (InterruptedException stopped) {
            close();
            Thread.currentThread().interrupt();
            throw new IOException("nats_start", stopped);
        } catch (JetStreamApiException | TimeoutException setup) {
            close();
            throw new IOException("nats_start", setup);
        } catch (IOException | RuntimeException setup) {
            close();
            throw setup;
        }
    }

    private void handle(PollServer handler, Connection client, @Nullable JetStream jet, String response, Message message) {
        try {
            var header = message.getHeaders();
            String snapshot = header == null ? null : header.getFirst(MARKER);
            byte[] raw = message.getData();
            if (snapshot == null || !snapshot.matches("[1-9][0-9]{0,8}") || raw.length < 2 || raw.length > BODY_LIMIT) {
                if (jet != null) message.ackSync(IO);
                return;
            }
            var row = JsonNodeFactory.instance.objectNode().put("protocol", "nats").put("security", "mtls13")
                    .put("jetstream", jet != null).put("request_subject", message.getSubject()).put("response_subject", response)
                    .put("nats_snapshot", snapshot).put("command_wait_ms", 750);
            byte[] body;
            try {
                body = handler.streamMessage(raw, row);
            } catch (IllegalArgumentException | IOException rejected) {
                if (jet != null) message.ackSync(IO);
                return;
            }
            var headers = new Headers().add(MARKER, snapshot);
            long publishing = System.nanoTime();
            if (jet == null) {
                client.publish(response, headers, body);
                row.put("response_publish_ns", since(publishing));
                client.flush(IO);
                row.put("response_flush_ns", since(publishing));
            } else {
                var meta = message.metaData();
                row.put("request_stream_sequence", Long.toString(meta.streamSequence()))
                        .put("request_delivery_count", Long.toString(meta.deliveredCount()));
                row.put("response_publish_ns", since(publishing));
                var published = jet.publish(response, headers, body, PublishOptions.builder().messageId(snapshot).build());
                row.put("response_broker_ack_ns", since(publishing)).put("response_stream_sequence", Long.toString(published.getSeqno()))
                        .put("response_duplicate_publish", published.isDuplicate());
                long acknowledging = System.nanoTime();
                message.ackSync(IO);
                row.put("request_consumer_ack_ns", since(acknowledging));
            }
            handler.record(row.put("request_sha256", PollServer.digest(raw)).put("response_sha256", PollServer.digest(body)));
            handler.pauseReads(row);
        } catch (InterruptedException stopped) {
            Thread.currentThread().interrupt();
            if (!closed) failed = true;
        } catch (IOException | JetStreamApiException | TimeoutException | RuntimeException problem) {
            if (!closed) failed = true;
        }
    }

    private static String since(long started) { return Long.toString(System.nanoTime() - started); }

    @Override public void close() throws IOException {
        closed = true;
        try {
            try {
                if (worker != null && !worker.join(Duration.ofSeconds(5))) throw new IOException("nats_shutdown");
            } finally {
                if (connection != null) connection.close();
            }
        } catch (InterruptedException stopped) {
            Thread.currentThread().interrupt();
            throw new IOException("nats_shutdown", stopped);
        }
    }
}
