package org.kohmar.web.experiment.infrastructure.benchmark;

import com.rabbitmq.client.AMQP;
import com.rabbitmq.client.BuiltinExchangeType;
import com.rabbitmq.client.Channel;
import com.rabbitmq.client.Connection;
import com.rabbitmq.client.ConnectionFactory;
import com.rabbitmq.client.Delivery;
import com.rabbitmq.client.ReturnCallback;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.net.ssl.SSLContext;
import org.jspecify.annotations.Nullable;
import tools.jackson.databind.node.JsonNodeFactory;

public final class RabbitListener implements RabbitServer {
    private static final int LIMIT = 1 << 20;
    private static final String MIME = "application/x-protobuf";
    private static final Map<String, Object> QUEUE = Map.of("x-queue-type", "classic", "x-max-length", 512,
            "x-max-length-bytes", 64 * LIMIT, "x-overflow", "reject-publish");
    private record Request(Delivery delivery, long received) {}
    private final ArrayBlockingQueue<Request> inbox = new ArrayBlockingQueue<>(1);
    private final AtomicBoolean returned = new AtomicBoolean();
    private final AtomicBoolean failed = new AtomicBoolean();
    private @Nullable Thread worker;
    private @Nullable Connection active;
    private volatile boolean closed;
    private int port;

    @Override public void probe() { options(); }
    @Override public int port() { return port; }
    @Override public boolean failed() { return failed.get(); }

    private static ConnectionFactory options() {
        var connection = new ConnectionFactory();
        connection.setHost("127.0.0.1");
        connection.setVirtualHost("/kohmar");
        connection.setUsername("bench");
        connection.setRequestedHeartbeat(10);
        connection.setRequestedChannelMax(2);
        connection.setConnectionTimeout(4000);
        connection.setHandshakeTimeout(4000);
        connection.setChannelRpcTimeout(4000);
        connection.setShutdownTimeout(1500);
        connection.setAutomaticRecoveryEnabled(false);
        connection.setTopologyRecoveryEnabled(false);
        return connection;
    }

    @Override public void start(PollServer handler, int listenPort, String exchange, SSLContext credentials,
                                boolean testRedelivery) throws IOException {
        port = listenPort;
        var settings = options();
        settings.setPort(port);
        settings.setPassword(Files.readString(Path.of("rabbit-password")));
        settings.useSslProtocol(credentials);
        settings.enableHostnameVerification();
        try {
            var connection = settings.newConnection("benchmark-java");
            active = connection;
            connection.addShutdownListener(signal -> {
                if (!closed && !signal.isInitiatedByApplication()) failed.set(true);
            });
            var publisher = channel(connection);
            publisher.exchangeDeclare(exchange, BuiltinExchangeType.DIRECT, true);
            for (String route : new String[]{"request", "response"}) {
                publisher.queueDeclare(exchange + "." + route, true, false, false, QUEUE);
                publisher.queueBind(exchange + "." + route, exchange, route);
            }
            publisher.confirmSelect();
            publisher.addReturnListener((ReturnCallback) reply -> returned.set(true));
            var receiver = consume(connection, exchange);
            worker = Thread.ofPlatform().daemon().name("benchmark-rabbit-consumer")
                    .start(() -> serve(handler, connection, publisher, receiver, exchange, testRedelivery));
        } catch (IOException | TimeoutException failure) {
            close();
            throw new IOException("rabbit_connect", failure);
        }
    }

    private static Channel channel(Connection connection) throws IOException {
        var result = connection.createChannel();
        if (result == null) throw new IOException("rabbit_channel");
        return result;
    }

    private Channel consume(Connection connection, String exchange) throws IOException {
        var receiver = channel(connection);
        receiver.basicQos(1);
        receiver.basicConsume(exchange + ".request", false, (tag, delivery) -> {
            if (!closed && !inbox.offer(new Request(delivery, System.nanoTime()))) failed.set(true);
        }, (com.rabbitmq.client.CancelCallback) tag -> {
            if (!closed) failed.set(true);
        });
        return receiver;
    }

    private void serve(PollServer handler, Connection connection, Channel publisher, Channel initial,
                       String exchange, boolean testRedelivery) {
        Channel receiver = initial;
        int consumerEpoch = 1;
        String interrupted = "";
        try {
            while (!closed) {
                var request = inbox.poll(100, TimeUnit.MILLISECONDS);
                if (request == null) continue;
                var delivery = request.delivery();
                var properties = delivery.getProperties();
                var envelope = delivery.getEnvelope();
                var correlation = properties.getCorrelationId();
                byte[] body = delivery.getBody();
                long tag = envelope.getDeliveryTag();
                if (correlation == null || !correlation.matches("[1-9][0-9]{0,8}") || !MIME.equals(properties.getContentType())
                        || !Integer.valueOf(2).equals(properties.getDeliveryMode()) || body.length < 2 || body.length > LIMIT) {
                    receiver.basicReject(tag, false);
                    continue;
                }
                var trace = JsonNodeFactory.instance.objectNode().put("protocol", "rabbitmq").put("security", "mtls13_vhost")
                        .put("exchange", exchange).put("request_route", "request").put("response_route", "response")
                        .put("rabbit_snapshot", correlation).put("request_redelivered", envelope.isRedeliver())
                        .put("consumer_epoch", consumerEpoch).put("delivery_tag", Long.toUnsignedString(tag))
                        .put("consumer_wait_ns", Long.toString(System.nanoTime() - request.received()))
                        .put("command_wait_ms", 750);
                byte[] reply;
                try {
                    reply = handler.streamMessage(body, trace);
                } catch (IllegalArgumentException | IOException rejected) {
                    receiver.basicReject(tag, false);
                    continue;
                }
                if (testRedelivery && interrupted.isEmpty() && trace.has("event_id")) {
                    interrupted = correlation;
                    receiver.abort();
                    receiver = consume(connection, exchange);
                    consumerEpoch++;
                    continue;
                }
                if (correlation.equals(interrupted)) trace.put("consumer_reconnected", true);
                var response = new AMQP.BasicProperties.Builder().contentType(MIME).deliveryMode(2).correlationId(correlation).build();
                returned.set(false);
                long started = System.nanoTime();
                publisher.basicPublish(exchange, "response", true, response, reply);
                trace.put("response_publish_ns", Long.toString(System.nanoTime() - started));
                if (!publisher.waitForConfirms(4000) || returned.get()) throw new IOException("rabbit_confirm");
                trace.put("response_broker_ack_ns", Long.toString(System.nanoTime() - started));
                long acknowledging = System.nanoTime();
                receiver.basicAck(tag, false);
                handler.record(trace.put("request_consumer_ack", true)
                        .put("request_consumer_ack_ns", Long.toString(System.nanoTime() - acknowledging))
                        .put("request_sha256", PollServer.digest(body)).put("response_sha256", PollServer.digest(reply)));
                handler.pauseReads(trace);
            }
        } catch (InterruptedException stopped) {
            Thread.currentThread().interrupt();
            if (!closed) failed.set(true);
        } catch (IOException | TimeoutException | RuntimeException failure) {
            if (!closed) failed.set(true);
        }
    }

    @Override public void close() throws IOException {
        closed = true;
        var receiver = worker;
        try {
            if (receiver != null && !receiver.join(Duration.ofSeconds(5))) throw new IOException("rabbit_shutdown");
        } catch (InterruptedException stopped) {
            Thread.currentThread().interrupt();
            throw new IOException("rabbit_shutdown", stopped);
        } finally {
            var connection = active;
            if (connection != null) connection.abort();
        }
    }
}
