package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Properties;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import org.apache.kafka.clients.admin.Admin;
import org.apache.kafka.clients.admin.NewTopic;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.consumer.KafkaConsumer;
import org.apache.kafka.clients.consumer.OffsetAndMetadata;
import org.apache.kafka.clients.producer.KafkaProducer;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.apache.kafka.common.TopicPartition;
import org.apache.kafka.common.errors.WakeupException;
import org.apache.kafka.common.serialization.ByteArrayDeserializer;
import org.apache.kafka.common.serialization.ByteArraySerializer;
import org.apache.kafka.common.serialization.StringDeserializer;
import org.apache.kafka.common.serialization.StringSerializer;
import org.apache.kafka.common.utils.AppInfoParser;
import org.jspecify.annotations.Nullable;
import tools.jackson.databind.node.JsonNodeFactory;

public final class KafkaListener implements KafkaServer {
    private static final String VERSION = "4.2.0";
    private static final String KEY = "lab";
    private static final String CORRELATION = "snapshot";
    private static final int BODY_LIMIT = 1024 * 1024;
    private static final int RECORD_LIMIT = BODY_LIMIT + 4096;
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(4);
    private final AtomicBoolean failed = new AtomicBoolean();
    private volatile @Nullable KafkaConsumer<String, byte[]> subscriber;
    private volatile boolean closed;
    private @Nullable Thread worker;
    private int port;

    @Override public void probe() {
        if (!VERSION.equals(AppInfoParser.getVersion())) throw new IllegalStateException("kafka_version");
    }

    @Override public int port() { return port; }
    @Override public boolean failed() { return failed.get(); }

    private static Properties options(int port) throws IOException {
        var properties = new Properties();
        properties.put("bootstrap.servers", "localhost:" + port);
        properties.put("security.protocol", "SSL");
        properties.put("ssl.enabled.protocols", "TLSv1.3");
        properties.put("ssl.endpoint.identification.algorithm", "https");
        properties.put("ssl.keystore.type", "PEM");
        properties.put("ssl.keystore.certificate.chain", Files.readString(Path.of("java.pem")));
        properties.put("ssl.keystore.key", Files.readString(Path.of("java.key")));
        properties.put("ssl.truststore.type", "PEM");
        properties.put("ssl.truststore.certificates", Files.readString(Path.of("ca.pem")));
        properties.put("request.timeout.ms", "4000");
        return properties;
    }

    private static NewTopic topic(String name) {
        return new NewTopic(name, 1, (short) 1).configs(Map.of("max.message.bytes", Integer.toString(RECORD_LIMIT),
                "segment.bytes", "2097152", "retention.bytes", "67108864", "min.insync.replicas", "1"));
    }

    @Override public void start(PollServer handler, int listenPort, String namespace) throws IOException {
        probe();
        port = listenPort;
        String request = namespace + ".request";
        String response = namespace + ".response";
        var options = options(port);
        options.put("default.api.timeout.ms", "12000");
        try (var admin = Admin.create(options)) {
            admin.createTopics(List.of(topic(request), topic(response))).all().get(12, TimeUnit.SECONDS);
        } catch (InterruptedException stopped) {
            Thread.currentThread().interrupt();
            throw new IOException("kafka_topics", stopped);
        } catch (java.util.concurrent.ExecutionException | java.util.concurrent.TimeoutException | RuntimeException failure) {
            throw new IOException("kafka_topics", failure);
        }
        worker = Thread.ofPlatform().daemon().name("benchmark-kafka-consumer")
                .start(() -> serve(handler, options, new TopicPartition(request, 0), response, namespace + ".java"));
    }

    private static KafkaProducer<String, byte[]> publisher(Properties options) {
        var settings = new Properties();
        settings.putAll(options);
        settings.put("acks", "all");
        settings.put("enable.idempotence", "true");
        settings.put("max.in.flight.requests.per.connection", "1");
        settings.put("batch.size", "0");
        settings.put("linger.ms", "0");
        settings.put("delivery.timeout.ms", "5000");
        settings.put("max.block.ms", "4000");
        settings.put("max.request.size", Integer.toString(RECORD_LIMIT));
        return new KafkaProducer<>(settings, new StringSerializer(), new ByteArraySerializer());
    }

    private static KafkaConsumer<String, byte[]> consumer(Properties options, String group) {
        var settings = new Properties();
        settings.putAll(options);
        settings.put("group.id", group);
        settings.put("enable.auto.commit", "false");
        settings.put("auto.offset.reset", "earliest");
        settings.put("max.poll.records", "1");
        settings.put("max.partition.fetch.bytes", Integer.toString(RECORD_LIMIT));
        return new KafkaConsumer<>(settings, new StringDeserializer(), new ByteArrayDeserializer());
    }

    private void serve(PollServer handler, Properties options, TopicPartition input, String output, String group) {
        try {
            var producer = publisher(options);
            try {
                var consumer = consumer(options, group);
                subscriber = consumer;
                try {
                    consumer.assign(List.of(input));
                    while (!closed) {
                        for (var record : consumer.poll(Duration.ofMillis(100))) {
                            exchange(handler, producer, consumer, input, output, record);
                        }
                    }
                } finally {
                    subscriber = null;
                    consumer.close(Duration.ofMillis(500));
                }
            } finally {
                producer.close(Duration.ofMillis(500));
            }
        } catch (InterruptedException stopped) {
            Thread.currentThread().interrupt();
            if (!closed) failed.set(true);
        } catch (WakeupException stopped) {
            if (!closed) failed.set(true);
        } catch (IOException | java.util.concurrent.ExecutionException | java.util.concurrent.TimeoutException | RuntimeException failure) {
            if (!closed) failed.set(true);
        }
    }

    private static void exchange(PollServer handler, KafkaProducer<String, byte[]> producer,
                                 KafkaConsumer<String, byte[]> consumer, TopicPartition input, String output,
                                 ConsumerRecord<String, byte[]> record)
            throws IOException, InterruptedException, java.util.concurrent.ExecutionException, java.util.concurrent.TimeoutException {
        var marker = record.headers().lastHeader(CORRELATION);
        byte[] raw = record.value();
        if (marker == null || marker.value() == null || marker.value().length > 9 || !KEY.equals(record.key())
                || raw == null || raw.length < 2 || raw.length > BODY_LIMIT) {
            commit(consumer, input, record.offset());
            return;
        }
        String snapshot = new String(marker.value(), StandardCharsets.US_ASCII);
        if (!snapshot.matches("[1-9][0-9]{0,8}")) {
            commit(consumer, input, record.offset());
            return;
        }
        var trace = JsonNodeFactory.instance.objectNode().put("protocol", "kafka").put("security", "mtls13")
                .put("request_topic", input.topic()).put("response_topic", output).put("key", record.key())
                .put("partition", record.partition()).put("kafka_snapshot", snapshot)
                .put("request_offset", Long.toString(record.offset())).put("command_wait_ms", 750);
        byte[] body;
        try {
            body = handler.streamMessage(raw, trace);
        } catch (IllegalArgumentException | IOException rejected) {
            commit(consumer, input, record.offset());
            return;
        }
        long endOffset = Objects.requireNonNull(consumer.endOffsets(List.of(input), REQUEST_TIMEOUT).get(input));
        var response = new ProducerRecord<>(output, 0, record.key(), body);
        response.headers().add(CORRELATION, marker.value());
        long started = System.nanoTime();
        var pending = producer.send(response);
        trace.put("response_publish_ns", Long.toString(System.nanoTime() - started));
        var written = pending.get(5, TimeUnit.SECONDS);
        trace.put("response_broker_ack_ns", Long.toString(System.nanoTime() - started));
        long committing = System.nanoTime();
        commit(consumer, input, record.offset());
        handler.record(trace.put("request_commit_ns", Long.toString(System.nanoTime() - committing))
                .put("request_lag", Long.toString(endOffset - record.offset() - 1))
                .put("response_offset", Long.toString(written.offset()))
                .put("request_sha256", PollServer.digest(raw)).put("response_sha256", PollServer.digest(body)));
        handler.pauseReads(trace);
    }

    private static void commit(KafkaConsumer<String, byte[]> consumer, TopicPartition partition, long offset) {
        consumer.commitSync(Map.of(partition, new OffsetAndMetadata(offset + 1)), REQUEST_TIMEOUT);
    }

    @Override public void close() throws IOException {
        closed = true;
        var consumer = subscriber;
        if (consumer != null) consumer.wakeup();
        var current = worker;
        try {
            if (current != null && !current.join(Duration.ofSeconds(6))) throw new IOException("kafka_shutdown");
        } catch (InterruptedException stopped) {
            Thread.currentThread().interrupt();
            throw new IOException("kafka_shutdown", stopped);
        }
    }
}
