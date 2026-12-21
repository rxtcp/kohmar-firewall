package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.jspecify.annotations.Nullable;
import org.zeromq.SocketType;
import org.zeromq.ZAuth;
import org.zeromq.ZCert;
import org.zeromq.ZContext;
import org.zeromq.ZMQ;
import org.zeromq.ZMQException;
import tools.jackson.databind.node.JsonNodeFactory;

public final class CurveRouter implements ZmqServer {
    private static final String ADDRESS = "tcp://127.0.0.1";
    private static final int LIMIT = 1 << 20;
    // The transport limit applies before CURVE removes its envelope.
    private static final int AUTH_ENVELOPE_RESERVE = 128;
    private static final int HWM = 8;
    private static final int COMMAND_WAIT_MS = 750;
    private static final byte[] MISSING_ID = "test-absent".getBytes(StandardCharsets.US_ASCII);
    private final CompletableFuture<Integer> ready = new CompletableFuture<>();
    private final List<String> errors = new ArrayList<>();
    private volatile boolean closed;
    private volatile boolean failed;
    private int port;
    private @Nullable Thread worker;

    @Override public void probe() { ZMQ.Curve.generateKeyPair(); }

    @Override public void start(PollServer handler, boolean testMissingRoute) throws IOException {
        worker = Thread.ofPlatform().daemon().name("benchmark-curve-router").start(() -> serve(handler, testMissingRoute));
        try {
            port = ready.get(5, TimeUnit.SECONDS);
        } catch (InterruptedException stopped) {
            closed = true;
            Thread.currentThread().interrupt();
            throw new IOException("curve_start", stopped);
        } catch (ExecutionException | TimeoutException failure) {
            close();
            throw new IOException("curve_start", failure);
        }
    }

    @Override public int port() { return port; }
    @Override public boolean failed() { return failed; }
    @Override public List<String> errors() { return List.copyOf(errors); }

    private void serve(PollServer handler, boolean testMissingRoute) {
        try {
            var allowlist = Files.createDirectory(Path.of("curve-allowlist"));
            new ZCert(Files.readString(Path.of("dealer.pub"), StandardCharsets.US_ASCII))
                    .savePublic(allowlist.resolve("dealer.pub").toString());
            try (var context = new ZContext(1); var auth = new ZAuth(context)) {
                auth.allow("127.0.0.1").configureCurve(allowlist.toAbsolutePath().toString());
                try (var router = context.createSocket(SocketType.ROUTER)) {
                    if (!router.setLinger(0) || !router.setSndHWM(HWM) || !router.setRcvHWM(HWM)
                            || !router.setReceiveTimeOut(200) || !router.setSendTimeOut(200)
                            || !router.setMaxMsgSize((long) LIMIT + AUTH_ENVELOPE_RESERVE) || !router.setRouterMandatory(true)
                            || !router.setZapDomain("kohmar-benchmark")
                            || !router.setCurveServer(true)
                            || !router.setCurvePublicKey(key("router.pub")) || !router.setCurveSecretKey(key("router.key")))
                        throw new IOException("curve_options");
                    int bound = router.bindToRandomPort(ADDRESS);
                    if (bound < 1) throw new IOException("curve_bind");
                    ready.complete(bound);
                    if (testMissingRoute) probeMissingRoute(router);
                    while (!closed) {
                        byte[] route = router.recv();
                        if (route != null) handle(router, handler, route);
                    }
                }
            }
        } catch (IOException | RuntimeException failure) {
            failed = true;
            ready.completeExceptionally(failure);
        }
    }

    private void probeMissingRoute(ZMQ.Socket router) throws IOException {
        try {
            if (!router.sendMore(MISSING_ID) && router.errno() == ZMQ.Error.EHOSTUNREACH.getCode()) {
                error("unreachable");
                return;
            }
        } catch (ZMQException failure) {
            if (failure.getErrorCode() == ZMQ.Error.EHOSTUNREACH.getCode()) {
                error("unreachable");
                return;
            }
        }
        throw new IOException("missing_route_probe");
    }

    private void handle(ZMQ.Socket router, PollServer handler, byte[] route) throws IOException {
        byte[] snapshot = router.hasReceiveMore() ? router.recv() : null;
        byte[] body = router.hasReceiveMore() ? router.recv() : null;
        boolean extra = router.hasReceiveMore();
        for (int frames = 0; router.hasReceiveMore(); frames++) {
            if (frames == HWM || router.recv() == null) throw new IOException("multipart_limit");
        }
        String identity = new String(route, StandardCharsets.US_ASCII);
        if (extra || snapshot == null || snapshot.length != Long.BYTES || body == null || !identity.matches("client-[a-z]{1,12}")) {
            error("multipart");
            return;
        }
        if (body.length < 2 || body.length > LIMIT) {
            error("body_limit");
            return;
        }
        if (body[0] != 8 || body[1] != 1) {
            error("protocol_version");
            return;
        }
        var meta = JsonNodeFactory.instance.objectNode().put("protocol", "zmq").put("security", "curve")
                .put("mode", "router-dealer").put("routing_id", identity)
                .put("zmq_snapshot", Long.toUnsignedString(ByteBuffer.wrap(snapshot).getLong()))
                .put("request_frame_bytes", Integer.toString(body.length + Long.BYTES))
                .put("command_wait_ms", COMMAND_WAIT_MS);
        byte[] reply;
        try {
            reply = handler.streamMessage(body, meta);
        } catch (IllegalArgumentException | IOException rejected) {
            var reason = rejected.getMessage();
            error(reason != null && reason.matches("[a-z_]{1,32}") ? reason : "handler");
            return;
        }
        if (reply.length < 2 || reply.length > LIMIT) throw new IOException("body_limit");
        try {
            if (!router.sendMore(route)) {
                error(router.errno() == ZMQ.Error.EHOSTUNREACH.getCode() ? "unreachable" : "send_queue");
                return;
            }
            if (!router.sendMore(snapshot) || !router.send(reply)) throw new IOException("send_multipart");
        } catch (ZMQException failure) {
            if (failure.getErrorCode() != ZMQ.Error.EHOSTUNREACH.getCode()) throw failure;
            error("unreachable");
            return;
        }
        handler.record(meta.put("response_frame_bytes", Integer.toString(reply.length + Long.BYTES))
                .put("request_sha256", PollServer.digest(body)).put("response_sha256", PollServer.digest(reply)));
        handler.pauseReads(meta);
    }

    private static byte[] key(String file) throws IOException {
        String encoded = Files.readString(Path.of(file), StandardCharsets.US_ASCII);
        if (encoded.length() != 40) throw new IOException("curve_key");
        return ZMQ.Curve.z85Decode(encoded);
    }

    private void error(String reason) {
        if (errors.size() < 64) errors.add(reason);
    }

    @Override public void close() throws IOException {
        closed = true;
        try {
            var active = worker;
            if (active != null && !active.join(Duration.ofSeconds(3))) throw new IOException("curve_shutdown");
        } catch (InterruptedException stopped) {
            Thread.currentThread().interrupt();
            throw new IOException("curve_shutdown", stopped);
        }
    }
}
