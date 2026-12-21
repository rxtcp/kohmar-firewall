package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import org.jspecify.annotations.Nullable;
import tools.jackson.databind.node.JsonNodeFactory;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

public final class QuicListener implements QuicServer {
    private static final int LIMIT = 1 << 20;
    private static final int COMMAND_WAIT_MS = 750;
    private final AtomicBoolean failed = new AtomicBoolean();
    private final List<Thread> workers = new ArrayList<>();
    private volatile boolean closed;
    private long listener;
    private int port;
    private @Nullable Api runtime;

    private record Api(MethodHandle probe, MethodHandle open, MethodHandle receive, MethodHandle send,
                       MethodHandle abort, MethodHandle close) {
        static Api load(Path path) {
            // The runtime has process-lifetime threads. Each endpoint still closes its listener and streams.
            var symbols = SymbolLookup.libraryLookup(path.toAbsolutePath(), Arena.global());
            return new Api(
                    bind(symbols, "probe", FunctionDescriptor.of(JAVA_INT)),
                    bind(symbols, "server", FunctionDescriptor.of(JAVA_LONG, ADDRESS, ADDRESS, ADDRESS, ADDRESS)),
                    bind(symbols, "receive", FunctionDescriptor.of(JAVA_INT, JAVA_LONG, JAVA_INT, ADDRESS, JAVA_INT,
                            JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS)),
                    bind(symbols, "respond", FunctionDescriptor.of(JAVA_INT, JAVA_LONG, JAVA_LONG, ADDRESS, JAVA_INT)),
                    bind(symbols, "abort", FunctionDescriptor.ofVoid(JAVA_LONG, JAVA_LONG)),
                    bind(symbols, "close", FunctionDescriptor.ofVoid(JAVA_LONG)));
        }

        private static MethodHandle bind(SymbolLookup symbols, String name, FunctionDescriptor descriptor) {
            return Linker.nativeLinker().downcallHandle(symbols.find("kohmar_quic_" + name).orElseThrow(), descriptor);
        }
    }

    @Override public void probe(Path library) throws IOException {
        try {
            if ((int) Api.load(library).probe().invokeExact() != 1) throw new IOException("quic_runtime");
        } catch (Throwable failure) {
            throw new IOException("quic_runtime", failure);
        }
    }

    @Override public void start(PollServer handler) throws IOException {
        try (var memory = Arena.ofConfined()) {
            var api = Api.load(Path.of("quic.so"));
            runtime = api;
            var bound = memory.allocate(JAVA_INT);
            listener = (long) api.open().invokeExact(memory.allocateFrom("ca.pem"), memory.allocateFrom("server.pem"),
                    memory.allocateFrom("server.key"), bound);
            if (listener == 0) throw new IOException("quic_listener");
            port = bound.get(JAVA_INT, 0);
            startLane(api, handler, 1, "telemetry");
            startLane(api, handler, 2, "commands");
        } catch (Throwable failure) {
            close();
            throw new IOException("quic_listener", failure);
        }
    }

    private void startLane(Api api, PollServer handler, int lane, String name) {
        workers.add(Thread.ofPlatform().daemon().name("benchmark-quic-" + name).start(() -> serve(api, handler, lane, name)));
    }

    private void serve(Api api, PollServer handler, int lane, String name) {
        try (var memory = Arena.ofConfined()) {
            var input = memory.allocate(LIMIT);
            var buffer = memory.allocate(LIMIT);
            var request = memory.allocate(JAVA_LONG);
            var stream = memory.allocate(JAVA_LONG);
            var session = memory.allocate(JAVA_INT);
            var resumed = memory.allocate(JAVA_INT);
            while (!closed) {
                int count = (int) api.receive().invokeExact(listener, lane, input, LIMIT, 100, request, stream, session, resumed);
                if (count < 0) throw new IOException("quic_read");
                if (count == 0) continue;
                long current = request.get(JAVA_LONG, 0);
                byte[] body = input.asSlice(0, count).toArray(JAVA_BYTE);
                var meta = JsonNodeFactory.instance.objectNode().put("protocol", "quic").put("security", "mtls13")
                        .put("lane", name).put("session", session.get(JAVA_INT, 0)).put("resumed", resumed.get(JAVA_INT, 0) == 1)
                        .put("stream_id", Long.toString(stream.get(JAVA_LONG, 0)))
                        .put("command_wait_ms", lane == 2 ? COMMAND_WAIT_MS : 0)
                        .put("request_frame_bytes", Integer.toString(count + 5));
                byte[] reply;
                try {
                    reply = handler.streamMessage(body, meta);
                } catch (IllegalArgumentException | IOException rejected) {
                    api.abort().invokeExact(listener, current);
                    continue;
                }
                if (reply.length < 2 || reply.length > LIMIT) throw new IOException("body_limit");
                buffer.asSlice(0, reply.length).copyFrom(MemorySegment.ofArray(reply));
                if ((int) api.send().invokeExact(listener, current, buffer, reply.length) == 1) {
                    handler.record(meta.put("response_frame_bytes", Integer.toString(reply.length + 5))
                            .put("request_sha256", PollServer.digest(body)).put("response_sha256", PollServer.digest(reply)));
                    handler.pauseReads(meta);
                }
            }
        } catch (Throwable failure) {
            if (!closed) failed.set(true);
        }
    }

    @Override public int port() { return port; }
    @Override public boolean failed() { return failed.get(); }

    @Override public void close() throws IOException {
        if (closed) return;
        closed = true;
        try {
            for (var worker : workers)
                if (!worker.join(Duration.ofSeconds(6))) throw new IOException("quic_shutdown");
            var api = runtime;
            if (api != null && listener != 0) api.close().invokeExact(listener);
        } catch (InterruptedException stopped) {
            Thread.currentThread().interrupt();
            throw new IOException("quic_shutdown", stopped);
        } catch (Throwable failure) {
            throw new IOException("quic_shutdown", failure);
        }
    }
}
