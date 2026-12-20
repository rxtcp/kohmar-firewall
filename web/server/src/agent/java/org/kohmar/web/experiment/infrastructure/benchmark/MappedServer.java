package org.kohmar.web.experiment.infrastructure.benchmark;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.nio.file.Path;
import tools.jackson.databind.node.JsonNodeFactory;

final class MappedServer implements AutoCloseable {
    private static final int LIMIT = 1024 * 1024;
    private static final int TIMEOUT = 1;
    private static final Path RING = Path.of("../ipc.ring");
    private static final Path LIBRARY = Path.of("../ipc-ring.so").toAbsolutePath().normalize();

    private record Calls(MethodHandle open, MethodHandle close, MethodHandle receive, MethodHandle send, MethodHandle peak) {
        private static MethodHandle bind(SymbolLookup symbols, String name, FunctionDescriptor descriptor) {
            return Linker.nativeLinker().downcallHandle(symbols.find("kohmar_ring_" + name).orElseThrow(), descriptor);
        }

        static Calls load(Path file) throws IOException {
            try {
                var symbols = SymbolLookup.libraryLookup(file, Arena.global());
                var abi = bind(symbols, "abi", FunctionDescriptor.of(JAVA_INT));
                if ((int) abi.invokeExact() != 1) throw new IOException("ring_abi");
                return new Calls(
                        bind(symbols, "open", FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS)),
                        bind(symbols, "close", FunctionDescriptor.ofVoid(ADDRESS)),
                        bind(symbols, "receive", FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS, ADDRESS)),
                        bind(symbols, "send", FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS)),
                        bind(symbols, "peak", FunctionDescriptor.of(JAVA_INT, ADDRESS)));
            } catch (Throwable failure) {
                throw asIo(failure);
            }
        }

        MemorySegment connect(int generation) throws IOException {
            try (var arena = Arena.ofConfined()) {
                var handle = arena.allocate(ADDRESS);
                var path = arena.allocateFrom(RING.toString());
                if ((int) open.invokeExact(path, generation, 1, handle) != 0) throw new IOException("ring_open");
                return handle.get(ADDRESS, 0);
            } catch (Throwable failure) {
                throw asIo(failure);
            }
        }
    }

    private final Calls calls;
    private final Thread worker;
    private volatile boolean closed;
    private volatile String reason = "ok";

    MappedServer(PollServer handler, String attempt, int generation) throws IOException {
        calls = Calls.load(LIBRARY);
        var ring = calls.connect(generation);
        worker = Thread.ofPlatform().daemon().name("benchmark-mmap").start(() -> serve(ring, handler, attempt, generation));
    }

    static void probe(Path library) throws IOException { Calls.load(library); }

    private static IOException asIo(Throwable failure) {
        if (failure instanceof Error error) throw error;
        return failure instanceof IOException io ? io : new IOException("ring_call", failure);
    }

    private void serve(MemorySegment ring, PollServer handler, String attempt, int generation) {
        try (var arena = Arena.ofConfined()) {
            var buffer = arena.allocate(LIMIT);
            var size = arena.allocate(JAVA_INT);
            var publication = arena.allocate(JAVA_LONG);
            while (!closed) {
                var receive = calls.receive();
                int status = (int) receive.invokeExact(ring, buffer, LIMIT, 50, size, publication);
                if (status == TIMEOUT) continue;
                if (status != 0) throw new IOException("ring_receive");
                int length = size.get(JAVA_INT, 0);
                var trace = JsonNodeFactory.instance.objectNode().put("protocol", "mmap").put("session", 1)
                        .put("attempt_id", attempt).put("generation", generation)
                        .put("request_publication", Long.toString(publication.get(JAVA_LONG, 0)))
                        .put("request_frame_bytes", Integer.toString(length + 16));
                var result = handler.streamMessage(buffer.asSlice(0, length).toArray(JAVA_BYTE), trace);
                if (result.length == 0 || result.length > LIMIT) throw new IOException("body_limit");
                buffer.asSlice(0, result.length).copyFrom(MemorySegment.ofArray(result));
                var send = calls.send();
                long until = System.nanoTime() + 5_000_000_000L;
                do {
                    status = (int) send.invokeExact(ring, buffer, result.length, 50, publication);
                } while (status == TIMEOUT && !closed && System.nanoTime() < until);
                if (status != 0) throw new IOException("ring_send");
                var peak = calls.peak();
                trace.put("response_publication", Long.toString(publication.get(JAVA_LONG, 0)))
                        .put("response_frame_bytes", Integer.toString(result.length + 16))
                        .put("copy_bytes", Integer.toString(2 * (length + result.length)))
                        .put("ring_peak", (int) peak.invokeExact(ring));
                handler.record(trace);
                handler.pauseReads(trace);
            }
        } catch (Throwable failure) {
            if (!closed) {
                String message = asIo(failure).getMessage();
                reason = message != null && message.matches("[a-z_]{1,32}") ? message : "ring_call";
            }
        } finally {
            try {
                calls.close().invokeExact(ring);
            } catch (Throwable failure) {
                reason = "ring_close";
            }
        }
    }

    String reason() { return reason; }

    @Override public void close() throws IOException {
        closed = true;
        worker.interrupt();
        try {
            worker.join(1000);
        } catch (InterruptedException stopped) {
            Thread.currentThread().interrupt();
            throw new IOException("interrupted", stopped);
        }
        if (worker.isAlive()) throw new IOException("worker_running");
    }
}
