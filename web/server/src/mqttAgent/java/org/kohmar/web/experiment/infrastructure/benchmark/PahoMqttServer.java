package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.IOException;
import java.util.concurrent.ArrayBlockingQueue;
import javax.net.ssl.SSLContext;
import org.eclipse.paho.client.mqttv3.MqttCallback;
import org.eclipse.paho.client.mqttv3.MqttClient;
import org.eclipse.paho.client.mqttv3.MqttConnectOptions;
import org.eclipse.paho.client.mqttv3.MqttException;
import org.eclipse.paho.client.mqttv3.MqttMessage;
import org.eclipse.paho.client.mqttv3.IMqttDeliveryToken;
import org.eclipse.paho.client.mqttv3.persist.MemoryPersistence;
import org.jspecify.annotations.Nullable;
import tools.jackson.databind.node.JsonNodeFactory;

public final class PahoMqttServer implements MqttServer {
    private static final int BODY_LIMIT = 1024 * 1024;
    private record Request(String sequence, byte[] payload) {}

    private final ArrayBlockingQueue<Request> inbox = new ArrayBlockingQueue<>(8);
    private @Nullable MqttClient client;
    private @Nullable Thread worker;
    private volatile boolean failed;
    private volatile boolean closed;
    private int port;

    @Override public void probe() { options(); }

    private static MqttConnectOptions options() {
        var options = new MqttConnectOptions();
        options.setMqttVersion(MqttConnectOptions.MQTT_VERSION_3_1_1);
        options.setCleanSession(true);
        options.setAutomaticReconnect(false);
        options.setConnectionTimeout(4);
        options.setKeepAliveInterval(5);
        options.setMaxInflight(1);
        options.setHttpsHostnameVerificationEnabled(true);
        return options;
    }

    @Override public void start(PollServer handler, int port, String topic, int qos, SSLContext credentials) throws IOException {
        if (port < 1 || port > 65535) throw new IOException("broker_port");
        this.port = port;
        var requests = topic + "/cpp/to-java/";
        var replies = topic + "/java/to-cpp/";
        try {
            var link = new MqttClient("ssl://127.0.0.1:" + port, MqttClient.generateClientId(), new MemoryPersistence());
            client = link;
            link.setTimeToWait(5000);
            link.setCallback(new MqttCallback() {
                @Override public void connectionLost(Throwable problem) { failed = !closed; }
                @Override public void deliveryComplete(IMqttDeliveryToken token) { }
                @Override public void messageArrived(String name, MqttMessage message) {
                    if (closed || !name.startsWith(requests) || message.isRetained() || message.getQos() != qos)
                        return;
                    var sequence = name.substring(requests.length());
                    var body = message.getPayload();
                    if (sequence.matches("[1-9][0-9]{0,8}") && body.length > 0 && body.length <= BODY_LIMIT
                            && !inbox.offer(new Request(sequence, body.clone())))
                        failed = true;
                }
            });
            var options = options();
            options.setSocketFactory(credentials.getSocketFactory());
            link.connect(options);
            int[] granted = link.subscribeWithResponse(requests + "+", qos).getGrantedQos();
            if (granted.length != 1 || granted[0] != qos) throw new IOException("broker_qos");
            worker = Thread.ofPlatform().daemon().name("benchmark-mqtt")
                    .start(() -> serve(handler, link, requests, replies, qos));
        } catch (MqttException failure) {
            disconnect();
            throw new IOException("broker_connect", failure);
        } catch (IOException failure) {
            disconnect();
            throw failure;
        }
    }

    private void serve(PollServer handler, MqttClient link, String requests, String replies, int qos) {
        try {
            while (!closed && !failed) {
                var request = inbox.take();
                var trace = JsonNodeFactory.instance.objectNode().put("protocol", "mqtt").put("mqtt_qos", qos)
                        .put("mqtt_snapshot", request.sequence()).put("request_topic", requests + request.sequence())
                        .put("response_topic", replies + request.sequence());
                byte[] response;
                try {
                    response = handler.streamMessage(request.payload(), trace);
                } catch (IOException | IllegalArgumentException invalid) {
                    continue;
                }
                if (closed || response.length == 0 || response.length > BODY_LIMIT) continue;
                long sent = System.nanoTime();
                link.publish(replies + request.sequence(), response, qos, false);
                var elapsed = Long.toString(System.nanoTime() - sent);
                trace.put("response_publish_ns", elapsed);
                if (qos > 0) trace.put("response_broker_ack_ns", elapsed);
                handler.record(trace);
                handler.pauseReads(trace);
            }
        } catch (MqttException | IOException failure) {
            failed = !closed;
        } catch (InterruptedException stopped) {
            Thread.currentThread().interrupt();
        }
    }

    @Override public int port() { return port; }
    @Override public boolean failed() { return failed; }

    private void disconnect() throws IOException {
        var link = client;
        if (link == null) return;
        try {
            if (link.isConnected()) link.disconnectForcibly(0, 1000, true);
        } catch (MqttException stopped) {
            if (!failed) throw new IOException("broker_disconnect", stopped);
        } finally {
            try {
                link.close(true);
            } catch (MqttException stopped) {
                throw new IOException("broker_close", stopped);
            }
        }
    }

    @Override public void close() throws IOException {
        closed = true;
        var thread = worker;
        if (thread != null) thread.interrupt();
        disconnect();
        if (thread == null) return;
        try {
            thread.join(1500);
        } catch (InterruptedException stopped) {
            Thread.currentThread().interrupt();
            throw new IOException("interrupted", stopped);
        }
        if (thread.isAlive()) throw new IOException("worker_running");
        inbox.clear();
    }
}
