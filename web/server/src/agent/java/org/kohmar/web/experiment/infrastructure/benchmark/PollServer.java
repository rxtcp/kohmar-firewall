package org.kohmar.web.experiment.infrastructure.benchmark;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsExchange;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;
import java.io.BufferedWriter;
import java.io.ByteArrayInputStream;
import java.util.zip.InflaterInputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.lang.management.ManagementFactory;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.util.BitSet;
import java.util.HexFormat;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import org.jspecify.annotations.Nullable;
import org.kohmar.web.experiment.infrastructure.filesystem.ObservationLog;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

public final class PollServer implements AutoCloseable {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final int LIMIT = 1048576;
    private static final String COMMAND = "235cd369-ec49-4ec6-90df-067bcc63d392";
    private static final String SSE_ROUTE = "/benchmark/v1/sse/events";
    private static final byte[] HEARTBEAT = ": ping\n\n".getBytes(StandardCharsets.US_ASCII);
    private static long allocated() {
        var threads = ManagementFactory.getThreadMXBean();
        if (threads instanceof com.sun.management.ThreadMXBean extended && extended.isThreadAllocatedMemorySupported()
                && extended.isThreadAllocatedMemoryEnabled()) return extended.getTotalThreadAllocatedBytes();
        return -1;
    }

    private static long collectionTime() {
        long sum = 0;
        for (var collector : ManagementFactory.getGarbageCollectorMXBeans()) {
            long time = collector.getCollectionTime();
            if (time < 0) return -1;
            sum += time;
        }
        return sum;
    }

    private final long allocatedBefore = allocated();
    private final long collectionBefore = collectionTime();
    private static final ObjectNode CONTROL = new Inputs.Sample(42, 0, "command", 256, 1, 1).at(0);
    private final String attempt;
    private final boolean compressed;
    private final int holdMs;
    private final @Nullable ThreadPoolExecutor notifications;
    private final AtomicBoolean subscribed = new AtomicBoolean();
    private final AtomicInteger subscriptions = new AtomicInteger();
    private final PollWire wire;
    private final long origin = System.nanoTime();
    private final @Nullable HttpsServer server;
    private final @Nullable WebSocketServer stream;
    private final @Nullable RpcServer rpc;
    private final @Nullable Certificate client;
    private final @Nullable UnixSocketServer unix;
    private final @Nullable MappedServer mapped;
    private final @Nullable MqttServer mqtt;
    private final @Nullable ZmqServer zmq;
    private final @Nullable QuicServer quic;
    private final @Nullable RabbitServer rabbit;
    private final @Nullable KafkaServer kafka;
    private final @Nullable NatsServer nats;
    private final @Nullable TlsFrameServer tcp;
    private final int generation;
    private final Inputs.Sample sample;
    private final JsonNode run;
    private final String study;
    private final ObservationLog observations;
    private final BufferedWriter frames;
    private final BitSet seen = new BitSet();
    private final BitSet warmupSeen = new BitSet();
    private final boolean withCommand;
    private final @Nullable CommandSource source;
    private String fault;
    private volatile boolean applied;
    private final int[] highestSequence;
    private final long warmupNs;
    private final long urgentDueNs;
    private volatile long measureOrigin;
    private volatile long urgentIssuedNs = -1;
    private volatile boolean closed;
    private volatile boolean failed;

    private static Certificate certificate(String file) throws Exception {
        try (var input = Files.newInputStream(Path.of(file))) {
            return CertificateFactory.getInstance("X.509").generateCertificate(input);
        }
    }

    private record Credentials(KeyManagerFactory keys, TrustManagerFactory trust) {
        SSLContext context() throws Exception {
            var tls = SSLContext.getInstance("TLS");
            tls.init(keys.getKeyManagers(), trust.getTrustManagers(), null);
            return tls;
        }
    }

    private static Credentials credentials() throws Exception {
        char[] password = Files.readString(Path.of("server.ssl.key-store-password")).toCharArray();
        var identity = KeyStore.getInstance("PKCS12");
        try (var input = Files.newInputStream(Path.of("server.p12"))) {
            identity.load(input, password);
        }
        var keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keys.init(identity, password);
        var trust = KeyStore.getInstance("PKCS12");
        trust.load(null, null);
        trust.setCertificateEntry("issuer", certificate("ca.pem"));
        var managers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        managers.init(trust);
        return new Credentials(keys, managers);
    }

    public static void probe(String adapter) throws IOException {
        if (adapter.equals("T06") || adapter.equals("T12")) UnixSocketServer.probe();
        if (adapter.equals("T13")) RpcServer.load().probeUnix();
        if (adapter.equals("T18")) ZmqServer.load().probe();
        PollWire.load(adapter).size(JSON.createObjectNode());
    }

    public static void probeQuic(Path library) throws IOException {
        probe("T19");
        QuicServer.load().probe(library);
    }

    public static void probeMapped(Path library) throws IOException {
        probe("T07");
        MappedServer.probe(library);
    }

    public PollServer(String attempt, int generation) throws Exception {
        this.attempt = attempt;
        var contract = new Contract(Files.readAllBytes(Path.of("schema.json")));
        var plan = JSON.readTree(Path.of("plan.json"));
        var manifest = contract.read("manifest", Contract.canonical(plan.path("manifest")));
        wire = PollWire.load(manifest.path("request").path("variants").path(0).path("adapter").asText());
        if (!wire.adapter().equals(plan.path("adapter").asText())) throw new IOException("wrong_adapter");
        int index = plan.path("repeat").asInt();
        fault = plan.path("test_fault").asText("none");
        this.withCommand = plan.path("command").asBoolean();
        run = manifest.path("runs").path(index);
        study = manifest.path("study_id").asText();
        if (!attempt.equals(run.path("attempt_id").asText())) throw new IOException("wrong_attempt");
        var load = manifest.path("request").path("workload");
        sample = new Inputs.Sample(Long.parseUnsignedLong(load.path("seed").asText()), index,
                load.path("corpus").asText(), load.path("payload_bytes").path(0).asInt(),
                Integer.parseInt(run.path("count").asText()), Inputs.offeredRate(load),
                manifest.path("request").path("scenario").path("id").asText(), load.path("devices").path(0).asInt());
        highestSequence = new int[sample.devices()];
        if (!sample.inputsHash().equals(run.path("inputs_sha256").asText())) throw new IOException("input_hash");
        if (!sample.scheduleHash().equals(run.path("schedule_sha256").asText())) throw new IOException("schedule_hash");
        warmupNs = manifest.path("request").path("timing").path("warmup_s").asLong() * 1_000_000_000L;
        urgentDueNs = sample.scenario().equals("S06") ? sample.scheduledNs(sample.count() / 4) : -1;
        boolean local = wire.adapter().equals("T06") || wire.adapter().equals("T07") || wire.adapter().equals("T12");
        boolean brokered = wire.adapter().equals("T10");
        boolean curve = wire.adapter().equals("T18");
        boolean quicProfile = wire.adapter().equals("T19");
        boolean rabbitProfile = wire.adapter().equals("T20");
        boolean kafkaProfile = wire.adapter().equals("T21");
        boolean natsProfile = wire.adapter().equals("T22");
        this.generation = local || brokered || rabbitProfile || kafkaProfile || natsProfile ? generation : 0;
        if (this.generation != 0 && plan.path("generation").asInt() != generation)
            throw new IOException("generation");
        client = local || brokered || curve || quicProfile || rabbitProfile || kafkaProfile || natsProfile ? null : certificate("device.pem");
        boolean remote = manifest.path("request").path("placement").asText().equals("two_hosts");
        if (remote != Files.exists(Path.of("node.ip"))) throw new IOException("placement");
        String address = remote ? Files.readString(Path.of("node.ip")) : "127.0.0.1";
        var settings = manifest.path("plan").path("settings").path("transport");
        holdMs = settings.path("hold_ms").asInt();
        notifications = settings.path("notification").asText().equals("sse")
                ? new ThreadPoolExecutor(2, 2, 0, TimeUnit.MILLISECONDS, new ArrayBlockingQueue<>(4)) : null;
        compressed = settings.path("compression").asText().equals("deflate_request");
        boolean tls12 = settings.path("security").asText().equals("mtls12");
        frames = Files.newBufferedWriter(Path.of("handler.jsonl"));
        observations = new ObservationLog(Path.of("."), 512, 262144);
        source = load.path("direction").asText().equals("java_to_cpp")
                ? new CommandSource(sample, observations, manifest, run, wire, this.generation) : null;
        rpc = settings.path("protocol").asText().equals("grpc") ? RpcServer.load() : null;
        mqtt = brokered ? MqttServer.load() : null;
        zmq = curve ? ZmqServer.load() : null;
        quic = quicProfile ? QuicServer.load() : null;
        rabbit = rabbitProfile ? RabbitServer.load() : null;
        kafka = kafkaProfile ? KafkaServer.load() : null;
        nats = natsProfile ? NatsServer.load() : null;
        if (local) {
            tcp = null;
            server = null;
            stream = null;
            unix = settings.path("protocol").asText().equals("uds")
                    ? new UnixSocketServer(this, attempt, generation, wire.adapter().equals("T06")) : null;
            mapped = wire.adapter().equals("T07") ? new MappedServer(this, attempt, generation) : null;
            return;
        }
        unix = null;
        mapped = null;
        if (quic != null) {
            tcp = null;
            server = null;
            stream = null;
            if (remote) throw new IOException("placement");
            quic.start(this);
            return;
        }
        if (zmq != null) {
            tcp = null;
            server = null;
            stream = null;
            if (remote) throw new IOException("placement");
            zmq.start(this, fault.equals("missing_route"));
            return;
        }
        if (kafka != null) {
            tcp = null;
            server = null;
            stream = null;
            if (remote) throw new IOException("placement");
            int port = Integer.parseInt(Files.readString(Path.of("kafka-port")).strip());
            kafka.start(this, port, "kohmar." + study + "." + attempt + "." + generation);
            return;
        }
        var credentials = credentials();
        if (nats != null) {
            tcp = null;
            server = null;
            stream = null;
            if (remote) throw new IOException("placement");
            int port = Integer.parseInt(Files.readString(Path.of("nats-port")).strip());
            nats.start(this, port, "kohmar." + study + "." + attempt + "." + generation,
                    credentials.context(), settings.path("nats_delivery").asText().equals("jetstream"));
            return;
        }
        if (rabbit != null) {
            tcp = null;
            server = null;
            stream = null;
            if (remote) throw new IOException("placement");
            int port = Integer.parseInt(Files.readString(Path.of("rabbit-port")).strip());
            rabbit.start(this, port, "kohmar." + study + "." + attempt + "." + generation,
                    credentials.context(), fault.equals("redeliver"));
            return;
        }
        if (mqtt != null) {
            tcp = null;
            server = null;
            stream = null;
            int port = Integer.parseInt(Files.readString(Path.of("mqtt-port")).strip());
            mqtt.start(this, port, "kohmar/" + study + "/" + attempt + "/" + generation,
                    settings.path("mqtt_qos").asInt(), credentials.context());
            return;
        }
        var certificate = java.util.Objects.requireNonNull(client);
        tcp = settings.path("protocol").asText().equals("tcp")
                ? new TlsFrameServer(credentials.context(), address, certificate, this) : null;
        if (tcp != null) {
            server = null;
            stream = null;
        } else if (rpc != null) {
            server = null;
            stream = null;
            rpc.start(this, address, wire.adapter().equals("T13"), certificate, credentials.keys(), credentials.trust());
        } else if (settings.path("protocol").asText().equals("wss")) {
            server = null;
            stream = new WebSocketServer(credentials.context(), address, certificate, wire.media().equals("application/json") ? 1 : 2, this);
        } else {
            stream = null;
            server = HttpsServer.create(new InetSocketAddress(address, 0), 1);
            server.setHttpsConfigurator(new HttpsConfigurator(credentials.context()) {
                @Override
                public void configure(HttpsParameters parameters) {
                    var defaults = getSSLContext().getDefaultSSLParameters();
                    if (tls12) defaults.setProtocols(new String[]{"TLSv1.2"});
                    defaults.setNeedClientAuth(true);
                    parameters.setSSLParameters(defaults);
                }
            });
            if (notifications != null) {
                server.setExecutor(notifications);
                server.createContext(SSE_ROUTE, exchange -> subscribe((HttpsExchange) exchange));
            }
            server.createContext(wire.route(), exchange -> {
                if (holdMs != 0) {
                    synchronized (this) {
                        if (closed) exchange.close();
                        else handle((HttpsExchange) exchange);
                    }
                } else handle((HttpsExchange) exchange);
            });
            server.start();
        }
    }

    public void start() {
        measureOrigin = System.nanoTime() + warmupNs;
        if (source != null) source.start();
    }

    public String adapter() { return wire.adapter(); }

    public int port() {
        if (rabbit != null) return rabbit.port();
        if (kafka != null) return kafka.port();
        if (nats != null) return nats.port();
        if (quic != null) return quic.port();
        if (zmq != null) return zmq.port();
        if (mqtt != null) return mqtt.port();
        if (tcp != null) return tcp.port();
        if (unix != null || mapped != null || wire.adapter().equals("T13")) return 0;
        if (rpc != null) return rpc.port();
        if (stream != null) return stream.port();
        return java.util.Objects.requireNonNull(server).getAddress().getPort();
    }

    public boolean failed() {
        return failed || mapped != null && !mapped.reason().equals("ok") || mqtt != null && mqtt.failed()
                || zmq != null && zmq.failed() || quic != null && quic.failed() || rabbit != null && rabbit.failed()
                || kafka != null && kafka.failed() || nats != null && nats.failed();
    }

    private void validate(JsonNode event) throws IOException {
        var message = event.path("benchmark");
        int sourceId = Integer.parseInt(message.path("source_id").asText());
        long index = (Integer.parseInt(message.path("sequence").asText()) - 1L) * sample.devices() + sourceId - 1;
        String phase = event.path("phase").asText();
        boolean warmup = phase.equals("warmup") && warmupNs > 0;
        if ((!phase.equals("measure") && !warmup) || !event.path("type").equals(message.path("corpus"))
                || !event.path("send_index").isInt() || event.path("send_index").asInt() < 0
                || sourceId < 1 || sourceId > sample.devices() || index < 0 || index >= sample.count()
                || !java.util.Arrays.equals(Contract.canonical(sample.at((int) index)), Contract.canonical(message)))
            throw new IOException(index >= 0 && index < sample.count() && (warmup ? warmupSeen : seen).get((int) index)
                    ? "conflict" : "invalid_content");
    }

    private void observe(JsonNode event, long received) {
        var message = event.path("benchmark");
        var sequence = message.path("sequence").asText();
        var phase = event.path("phase").asText();
        var sourceId = message.path("source_id").asText();
        var key = message.path("correlation_id").asText();
        int source = Integer.parseInt(sourceId) - 1;
        int ordinal = Integer.parseInt(sequence);
        int index = (ordinal - 1) * sample.devices() + source;
        boolean measured = phase.equals("measure");
        var recorded = measured ? seen : warmupSeen;
        boolean duplicate = recorded.get(index);
        recorded.set(index);
        boolean outOfOrder = measured && !duplicate && ordinal < highestSequence[source];
        if (measured) highestSequence[source] = Math.max(highestSequence[source], ordinal);
        var row = JSON.createObjectNode().put("schema_version", 1).put("study_id", study)
                .put("variant_id", run.path("variant_id").asText()).put("run_id", run.path("run_id").asText())
                .put("attempt_id", attempt).put("node_id", "java").put("role", "receiver").put("phase", phase)
                .put("source_id", sourceId).put("stream_id", "main").put("sequence", sequence)
                .put("correlation_id", key).put("send_index", event.path("send_index").asInt())
                .put("operation", message.path("corpus").asText()).put("direction", "cpp_to_java").put("clock_id", "java-1-nano")
                .put("received_ns", Long.toString(received)).put("payload_bytes", sample.size()).put("outcome", "ok")
                .put("ack_level", "handler").put("duplicate", duplicate)
                .put("out_of_order", outOfOrder).put("content_verified", true);
        if (generation != 0) row.put("generation", generation).put("payload_sha256", message.path("content_sha256").asText());
        row.put("handled_ns", Long.toString(System.nanoTime() - origin));
        observations.offer(JSON.writeValueAsBytes(row));
    }

    private synchronized ObjectNode acknowledge(JsonNode frame, long received, ObjectNode trace) throws IOException {
        if (!frame.path("version").isInt() || frame.path("version").asInt() != 1 || !frame.path("device_id").asText().equals("lab")
                || !frame.path("boot_id").asText().equals(attempt) || !frame.path("events").isArray()
                || frame.path("events").size() > 64 || !frame.path("results").isArray()
                || frame.path("results").size() > 64) throw new IOException("protocol");
        if (source != null) {
            var answer = JSON.createObjectNode().put("version", 1).put("boot_id", attempt).put("ack_sequence", "0");
            answer.putArray("commands");
            if (notifications == null) source.exchange(frame, answer, trace,
                    trace.path("command_wait_ms").asInt(trace.path("poll_budget_ms").asInt()));
            else source.results(frame, answer, trace);
            return answer;
        }
        for (var entry : frame.path("events")) validate(entry);
        var reply = JSON.createObjectNode().put("version", 1).put("boot_id", attempt).put("ack_sequence", "0");
        var receipts = reply.putArray("receipts");
        var commands = reply.putArray("commands");
        for (var result : frame.path("results")) {
            if (!withCommand || (notifications != null && urgentIssuedNs < 0) || !COMMAND.equals(result.path("command_id").asText())
                    || !CONTROL.path("correlation_id").equals(result.path("correlation_id"))
                    || !CONTROL.path("content_sha256").equals(result.path("content_sha256"))
                    || result.path("send_index").asInt(-1) != 0
                    || !result.path("status").asText().equals("applied")) throw new IOException("command");
            if (!applied && urgentDueNs >= 0) trace.put("urgent_result_ns", Long.toString(System.nanoTime() - measureOrigin));
            if (notifications != null) trace.put("result_id", COMMAND);
            applied = true;
        }
        for (var entry : frame.path("events")) {
            observe(entry, received);
            reply.put("ack_sequence", entry.path("sequence").asText());
            var message = entry.path("benchmark");
            receipts.addObject().put("correlation_id", message.path("correlation_id").asText())
                    .put("content_sha256", message.path("content_sha256").asText())
                    .put("send_index", entry.path("send_index").asInt());
        }
        long running = System.nanoTime() - measureOrigin;
        if (notifications == null && (quic == null || trace.path("lane").asText().equals("commands"))
                && withCommand && !applied && (urgentDueNs < 0 || running >= urgentDueNs)) {
            if (urgentDueNs >= 0 && urgentIssuedNs < 0) {
                urgentIssuedNs = running;
                trace.put("urgent_scheduled_ns", Long.toString(urgentDueNs))
                        .put("urgent_issued_ns", Long.toString(urgentIssuedNs));
            }
            control(commands.addObject());
        }
        if (applied) reply.set("result_ack", frame.path("results"));
        return reply;
    }

    private static void control(ObjectNode command) {
        command.put("command_id", COMMAND).put("device_id", "lab").put("type", "policy_sync")
                .put("send_index", 0).set("benchmark", CONTROL);
    }

    static byte[] event(int id, byte[] document) {
        return ("id: " + id + "\nevent: command\ndata: " + new String(document, StandardCharsets.UTF_8) + "\n\n")
                .getBytes(StandardCharsets.UTF_8);
    }

    private byte @Nullable [] urgentEvent(int lastSent, ObjectNode reply, ObjectNode trace) throws InterruptedException {
        long running = System.nanoTime() - measureOrigin;
        if (lastSent != 0 || applied || measureOrigin == 0 || (urgentDueNs >= 0 && running < urgentDueNs)) {
            Thread.sleep(200);
            return null;
        }
        if (urgentIssuedNs < 0) urgentIssuedNs = running;
        trace.put("id", 1).put("command_id", COMMAND).put("send_index", 0)
                .put("urgent_scheduled_ns", Long.toString(urgentDueNs))
                .put("urgent_issued_ns", Long.toString(urgentIssuedNs));
        control(reply.withArray("commands").addObject());
        return event(1, wire.encode(reply));
    }

    private void subscribe(HttpsExchange exchange) throws IOException {
        try (exchange) {
            if (!java.util.Objects.requireNonNull(client).equals(exchange.getSSLSession().getPeerCertificates()[0])
                    || !exchange.getRequestMethod().equals("GET") || !exchange.getRequestURI().toString().equals(SSE_ROUTE)
                    || !"text/event-stream".equals(exchange.getRequestHeaders().getFirst("Accept"))
                    || exchange.getRequestHeaders().containsKey("Transfer-Encoding")
                    || exchange.getRequestHeaders().containsKey("Content-Length")
                    || (source == null && !withCommand)) {
                exchange.sendResponseHeaders(403, -1);
                return;
            }
            String header = exchange.getRequestHeaders().getFirst("Last-Event-ID");
            if (header != null && !header.matches("0|[1-9][0-9]{0,8}")) {
                exchange.sendResponseHeaders(400, -1);
                return;
            }
            int position = header == null ? 0 : Integer.parseInt(header);
            boolean available = source != null ? source.resumable(position)
                    : position >= (applied ? 1 : 0) && position <= (urgentIssuedNs < 0 ? 0 : 1);
            if (!available || !subscribed.compareAndSet(false, true)) {
                exchange.getResponseHeaders().set("X-Benchmark-SSE-Error", available ? "subscriber" : "position");
                exchange.sendResponseHeaders(409, -1);
                return;
            }
            try {
                sendEvents(exchange, position);
            } catch (IOException disconnected) {
                // A notification stream has no effect acknowledgement. The pending command can still be replayed.
            } catch (InterruptedException stopped) {
                Thread.currentThread().interrupt();
            } finally {
                subscribed.set(false);
            }
        }
    }

    private void sendEvents(HttpsExchange exchange, int position) throws IOException, InterruptedException {
        int session = subscriptions.incrementAndGet();
        exchange.getResponseHeaders().set("Content-Type", "text/event-stream");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.sendResponseHeaders(200, 0);
        var channel = JSON.createObjectNode().put("channel", "sse").put("session", session).put("resume", position)
                .put("http", exchange.getProtocol()).put("method", "GET").put("route", SSE_ROUTE).put("media", "text/event-stream")
                .put("server", exchange.getLocalAddress().getAddress().getHostAddress())
                .put("client", exchange.getRemoteAddress().getAddress().getHostAddress())
                .put("server_port", exchange.getLocalAddress().getPort()).put("client_port", exchange.getRemoteAddress().getPort())
                .put("tls", exchange.getSSLSession().getProtocol()).put("cipher", exchange.getSSLSession().getCipherSuite());
        var output = exchange.getResponseBody();
        output.write(HEARTBEAT);
        output.flush();
        int lastSent = 0;
        while (!closed) {
            var trace = channel.deepCopy();
            var reply = JSON.createObjectNode().put("version", 1).put("boot_id", attempt).put("ack_sequence", "0");
            reply.putArray("commands");
            byte[] data = source == null ? urgentEvent(lastSent, reply, trace) : source.nextEvent(lastSent, reply, trace);
            if (closed) break;
            if (data == null) {
                output.write(HEARTBEAT);
                output.flush();
                continue;
            }
            lastSent = trace.path("id").asInt();
            try {
                output.write(data);
                output.flush();
            } catch (IOException disconnected) {
                trace.put("write_failed", true);
                throw disconnected;
            } finally {
                record(trace.put("event_bytes", data.length).put("sha256", digest(data)));
            }
        }
    }

    static String digest(byte[] data) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
        } catch (NoSuchAlgorithmException missing) {
            throw new IllegalStateException(missing);
        }
    }

    ObjectNode streamMetadata(javax.net.ssl.SSLSocket socket, int session, int opcode, int bytes,
                              int fragments, int controls) {
        return JSON.createObjectNode().put("session", session).put("upgrade", 101).put("opcode", opcode)
                .put("fragments", fragments).put("controls", controls).put("request_frame_bytes", Integer.toString(bytes))
                .put("http", "WebSocket/13").put("media", wire.media()).put("route", wire.route()).put("compression", "off")
                .put("server", socket.getLocalAddress().getHostAddress()).put("client", socket.getInetAddress().getHostAddress())
                .put("server_port", socket.getLocalPort()).put("client_port", socket.getPort())
                .put("tls", socket.getSession().getProtocol()).put("cipher", socket.getSession().getCipherSuite());
    }

    private synchronized String measuredFault(JsonNode frame) {
        if (frame.path("events").valueStream().noneMatch(event -> event.path("phase").asText().equals("measure")))
            return "none";
        String action = fault;
        fault = "none";
        return action;
    }

    byte[] streamMessage(byte[] raw, ObjectNode meta) throws IOException {
        long received = System.nanoTime() - origin;
        var frame = wire.decode(raw);
        if (meta.has("mqtt_snapshot") && !meta.path("mqtt_snapshot").equals(frame.path("snapshot_sequence")))
            throw new IOException("snapshot_topic");
        if (meta.has("rabbit_snapshot") && !meta.path("rabbit_snapshot").equals(frame.path("snapshot_sequence")))
            throw new IOException("snapshot_route");
        if (meta.has("nats_snapshot") && !meta.path("nats_snapshot").equals(frame.path("snapshot_sequence")))
            throw new IOException("snapshot_subject");
        if (meta.has("kafka_snapshot") && !meta.path("kafka_snapshot").equals(frame.path("snapshot_sequence")))
            throw new IOException("snapshot_record");
        if (meta.has("zmq_snapshot") && !meta.path("zmq_snapshot").equals(frame.path("snapshot_sequence")))
            throw new IOException("snapshot_frame");
        if (quic != null && (meta.path("lane").asText().equals("commands")
                ? !frame.path("events").isEmpty() : !frame.path("results").isEmpty()))
            throw new IOException("quic_lane");
        long decoded = System.nanoTime() - origin;
        if (frame.path("events").size() > 1 || frame.path("results").size() > 1) throw new IOException("batch_limit");
        String action = measuredFault(frame);
        if (action.equals("deadline")) {
            try {
                Thread.sleep(1750);
            } catch (InterruptedException stopped) {
                Thread.currentThread().interrupt();
            }
            throw new IOException("deadline");
        }
        if (action.equals("slow_reader")) meta.put("read_pause_ms", 750);
        if (action.equals("split_reply") && meta.path("protocol").asText().equals("tcp")) meta.put("split_reply", true);
        if (action.equals("before")) throw new IOException("before");
        if (action.equals("slow")) {
            try {
                Thread.sleep(350);
            } catch (InterruptedException stopped) {
                Thread.currentThread().interrupt();
                throw new IOException(stopped);
            }
        }
        var reply = acknowledge(frame, received, meta);
        if (action.equals("after")) throw new IOException("after");
        var bytes = wire.encode(reply);
        if (generation != 0 && frame.path("events").size() == 1) {
            var event = frame.path("events").path(0);
            meta.put("event_id", event.path("benchmark").path("correlation_id").asText())
                    .put("event_sha256", event.path("benchmark").path("content_sha256").asText())
                    .put("event_send_index", event.path("send_index").asInt());
        }
        meta.put("request_bytes", Integer.toString(raw.length)).put("uncompressed_bytes", Integer.toString(raw.length))
                .put("response_bytes", Integer.toString(bytes.length)).put("decode_ns", Long.toString(decoded - received))
                .put("handle_ns", Long.toString(System.nanoTime() - origin - decoded))
                .put("commands", reply.path("commands").size()).put("applied", applied)
                .put("snapshot", frame.path("snapshot_sequence").asText());
        return bytes;
    }

    void pauseReads(ObjectNode meta) throws IOException {
        if (meta.has("read_pause_ms")) {
            try {
                Thread.sleep(meta.path("read_pause_ms").asLong());
            } catch (InterruptedException stopped) {
                Thread.currentThread().interrupt();
                throw new IOException(stopped);
            }
        }
    }

    synchronized void record(ObjectNode meta) throws IOException {
        frames.write(meta.toString());
        frames.newLine();
    }

    private void handle(HttpsExchange exchange) throws IOException {
        try (exchange) {
            if (!java.util.Objects.requireNonNull(client).equals(exchange.getSSLSession().getPeerCertificates()[0])
                    || !exchange.getRequestMethod().equals("POST")
                    || !exchange.getRequestURI().toString().equals(wire.route())) {
                exchange.sendResponseHeaders(403, -1);
                return;
            }
            if (!wire.media().equals(exchange.getRequestHeaders().getFirst("Content-Type"))) {
                exchange.sendResponseHeaders(415, -1);
                return;
            }
            byte[] raw = exchange.getRequestBody().readNBytes(LIMIT + 1);
            long received = System.nanoTime() - origin;
            if (raw.length > LIMIT) {
                exchange.sendResponseHeaders(413, -1);
                return;
            }
            String encoding = exchange.getRequestHeaders().getFirst("Content-Encoding");
            if (compressed ? !"deflate".equals(encoding) : encoding != null) {
                exchange.sendResponseHeaders(415, -1);
                return;
            }
            int length = raw.length;
            if (compressed) {
                try (var stream = new InflaterInputStream(new ByteArrayInputStream(raw))) {
                    raw = stream.readNBytes(LIMIT + 1);
                }
                if (raw.length > LIMIT) {
                    exchange.sendResponseHeaders(413, -1);
                    return;
                }
            }
            ObjectNode frame;
            ObjectNode reply;
            long decoded;
            var meta = JSON.createObjectNode();
            try {
                if (holdMs != 0) {
                    var header = exchange.getRequestHeaders().getFirst("X-Benchmark-Poll-Budget-Ms");
                    int budget = header == null ? holdMs : Integer.parseInt(header);
                    if (budget < 0 || budget > holdMs) throw new IOException("poll_budget");
                    meta.put("poll_budget_ms", budget);
                }
                frame = wire.decode(raw);
                decoded = System.nanoTime() - origin;
                String action = measuredFault(frame);
                if (action.equals("before")) return;
                if (action.equals("slow")) {
                    try {
                        Thread.sleep(350);
                    } catch (InterruptedException stopped) {
                        Thread.currentThread().interrupt();
                        return;
                    }
                }
                reply = acknowledge(frame, received, meta);
                if (action.equals("after")) return;
            } catch (IllegalArgumentException | IOException invalid) {
                if (holdMs != 0 && closed) return;
                exchange.sendResponseHeaders("conflict".equals(invalid.getMessage()) ? 409 : 400, -1);
                return;
            }
            var bytes = wire.encode(reply);
            long ready = System.nanoTime() - origin;
            exchange.getResponseHeaders().set("Content-Type", wire.media());
            if (holdMs != 0) {
                if (!meta.has("poll_wait_ns")) meta.put("poll_wait_ns", "0").put("poll_outcome", "immediate");
                exchange.getResponseHeaders().set("X-Benchmark-Poll-Wait-Ns", meta.path("poll_wait_ns").asText());
                exchange.getResponseHeaders().set("X-Benchmark-Poll-Outcome", meta.path("poll_outcome").asText());
            }
            meta.put("compression", compressed ? "deflate_request" : "off").put("uncompressed_bytes", Integer.toString(raw.length))
                    .put("media", wire.media()).put("route", wire.route()).put("request_bytes", Integer.toString(length))
                    .put("response_bytes", Integer.toString(bytes.length)).put("http", exchange.getProtocol())
                    .put("server", exchange.getLocalAddress().getAddress().getHostAddress())
                    .put("client", exchange.getRemoteAddress().getAddress().getHostAddress())
                    .put("server_port", exchange.getLocalAddress().getPort()).put("client_port", exchange.getRemoteAddress().getPort())
                    .put("cipher", exchange.getSSLSession().getCipherSuite())
                    .put("tls", exchange.getSSLSession().getProtocol()).put("decode_ns", Long.toString(decoded - received))
                    .put("handle_ns", Long.toString(ready - decoded)).put("commands", reply.path("commands").size())
                    .put("applied", applied).put("snapshot", frame.path("snapshot_sequence").asText());
            try {
                exchange.sendResponseHeaders(200, bytes.length);
                exchange.getResponseBody().write(bytes);
            } catch (IOException disconnected) {
                if (holdMs == 0 && notifications == null) throw disconnected;
                meta.put("reply_write_failed", true);
            }
            record(meta);
        } catch (IOException problem) {
            if (notifications == null && (!closed || holdMs == 0)) failed = true;
        } catch (RuntimeException problem) {
            failed = true;
        }
    }

    @Override
    public void close() throws IOException {
        if (closed) return;
        closed = true;
        if ((holdMs != 0 || notifications != null || tcp != null || zmq != null || quic != null || rabbit != null || kafka != null || nats != null)
                && source != null) source.stopWaiting();
        if (kafka != null) kafka.close();
        if (nats != null) nats.close();
        if (rabbit != null) rabbit.close();
        if (quic != null) quic.close();
        if (zmq != null) zmq.close();
        if (tcp != null) tcp.close();
        if (server != null) server.stop(0);
        if (notifications != null) {
            notifications.shutdownNow();
            try {
                if (!notifications.awaitTermination(3, TimeUnit.SECONDS)) throw new IOException("sse_shutdown");
            } catch (InterruptedException stopped) {
                Thread.currentThread().interrupt();
                throw new IOException(stopped);
            }
        }
        if (rpc != null) rpc.close();
        if (stream != null) stream.close();
        if (unix != null) unix.close();
        if (mapped != null) mapped.close();
        if (mqtt != null) mqtt.close();
        synchronized (this) {
            try (frames; observations) {
                if (source != null) source.finish();
                frames.flush();
            }
        }
        var index = JSON.createObjectNode().put("missing", Long.toString(observations.missing()));
        if (unix != null) index.set("ipc_errors", JSON.valueToTree(unix.errors()));
        if (tcp != null) index.set("tcp_errors", JSON.valueToTree(tcp.errors()));
        if (zmq != null) index.set("zmq_errors", JSON.valueToTree(zmq.errors()));
        if (mapped != null) index.put("ipc_status", mapped.reason());
        index.set("blocks", JSON.valueToTree(observations.blocks()));
        var runtime = index.putObject("runtime").put("scope", "server_lifetime");
        long bytes = allocated();
        long millis = collectionTime();
        if (allocatedBefore >= 0 && bytes >= allocatedBefore)
            runtime.put("allocated_bytes", Long.toString(bytes - allocatedBefore));
        else runtime.putNull("allocated_bytes");
        if (collectionBefore >= 0 && millis >= collectionBefore)
            runtime.put("gc_ms", Long.toString(millis - collectionBefore));
        else runtime.putNull("gc_ms");
        Files.write(Path.of("index.json"), JSON.writeValueAsBytes(index));
    }
}
