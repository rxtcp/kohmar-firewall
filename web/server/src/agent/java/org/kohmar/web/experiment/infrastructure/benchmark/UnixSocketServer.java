package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.EOFException;
import java.io.IOException;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import jdk.net.ExtendedSocketOptions;
import org.jspecify.annotations.Nullable;
import tools.jackson.databind.node.JsonNodeFactory;

final class UnixSocketServer implements AutoCloseable {
    static final Path SOCKET = Path.of("..", "ipc.sock");
    private static final int LIMIT = 1024 * 1024;
    private final ServerSocketChannel listener;
    private final AtomicReference<@Nullable SocketChannel> active = new AtomicReference<>();
    private final List<String> errors = new ArrayList<>();
    private final Thread worker;
    private volatile boolean closed;

    UnixSocketServer(PollServer handler, String attempt, int generation, boolean protobuf) throws IOException {
        var permissions = privateDirectory();
        var address = UnixDomainSocketAddress.of(SOCKET);
        listener = ServerSocketChannel.open(StandardProtocolFamily.UNIX);
        try {
            listener.bind(address, 1);
            recordOwner();
        } catch (IOException | RuntimeException failure) {
            listener.close();
            throw failure;
        }
        worker = Thread.ofPlatform().daemon().name("benchmark-uds")
                .start(() -> serve(handler, attempt, generation, permissions, protobuf));
    }

    static PosixFileAttributes privateDirectory() throws IOException {
        var permissions = Files.readAttributes(SOCKET.getParent(), PosixFileAttributes.class);
        if (!permissions.permissions().equals(PosixFilePermissions.fromString("rwx------")))
            throw new IOException("directory_permissions");
        return permissions;
    }

    static void recordOwner() throws IOException {
        Files.setPosixFilePermissions(SOCKET, PosixFilePermissions.fromString("rw-------"));
        var identity = Files.readAttributes(SOCKET, "unix:dev,ino", LinkOption.NOFOLLOW_LINKS);
        Files.writeString(Path.of("uds-owner"), identity.get("dev") + " " + identity.get("ino"),
                StandardOpenOption.CREATE_NEW);
    }

    static void probe() throws IOException {
        try (var channel = SocketChannel.open(StandardProtocolFamily.UNIX)) {
            if (!channel.supportedOptions().contains(ExtendedSocketOptions.SO_PEERCRED))
                throw new IOException("peer_credentials");
        }
    }

    private void serve(PollServer handler, String attempt, int generation, PosixFileAttributes permissions, boolean protobuf) {
        int session = 0;
        while (!closed) {
            try (var socket = listener.accept()) {
                active.set(socket);
                if (closed) return;
                var peer = socket.getOption(ExtendedSocketOptions.SO_PEERCRED);
                if (peer == null || !permissions.owner().equals(peer.user()) || !permissions.group().equals(peer.group()))
                    throw new IOException("peer_credentials");
                session++;
                for (byte[] body; (body = read(socket, protobuf)) != null;) {
                    var trace = JsonNodeFactory.instance.objectNode().put("protocol", "uds").put("session", session)
                            .put("attempt_id", attempt).put("generation", generation)
                            .put("request_frame_bytes", Integer.toString(body.length + Integer.BYTES));
                    var result = handler.streamMessage(body, trace);
                    if (result.length == 0 || result.length > LIMIT) throw new IOException("body_limit");
                    var header = ByteBuffer.allocate(Integer.BYTES).putInt(result.length).flip();
                    write(socket, header);
                    write(socket, ByteBuffer.wrap(result));
                    trace.put("response_frame_bytes", Integer.toString(result.length + Integer.BYTES));
                    handler.record(trace);
                    handler.pauseReads(trace);
                }
            } catch (IOException | IllegalArgumentException failure) {
                if (!closed && errors.size() < 64) {
                    String reason = failure.getMessage();
                    errors.add(reason != null && reason.matches("[a-z_]{1,32}") ? reason : "io_error");
                }
            } finally {
                active.set(null);
            }
        }
    }

    private static byte @Nullable [] read(SocketChannel socket, boolean protobuf) throws IOException {
        var header = ByteBuffer.allocate(Integer.BYTES);
        if (socket.read(header) < 0) return null;
        fill(socket, header, "truncated_header");
        int length = header.flip().getInt();
        if (length < 2 || length > LIMIT) throw new IOException("body_limit");
        var body = ByteBuffer.allocate(length);
        if (protobuf) {
            var version = ByteBuffer.allocate(2);
            fill(socket, version, "truncated_body");
            // Canonical v1 requests start with the varint tag and schema version.
            if (version.get(0) != 8 || version.get(1) != 1) throw new IOException("protocol_version");
            body.put(version.flip());
        }
        fill(socket, body, "truncated_body");
        return body.array();
    }

    private static void fill(SocketChannel socket, ByteBuffer target, String reason) throws IOException {
        while (target.hasRemaining()) {
            if (socket.read(target) < 0) throw new EOFException(reason);
        }
    }

    private static void write(SocketChannel socket, ByteBuffer buffer) throws IOException {
        while (buffer.hasRemaining()) socket.write(buffer);
    }

    List<String> errors() { return List.copyOf(errors); }

    @Override public void close() throws IOException {
        closed = true;
        worker.interrupt();
        try (listener; var socket = active.get()) {
            // Closing both channels releases accept or an unfinished frame.
        }
        try {
            worker.join(1000);
        } catch (InterruptedException stopped) {
            Thread.currentThread().interrupt();
            throw new IOException("interrupted", stopped);
        }
        if (worker.isAlive()) throw new IOException("worker_running");
    }
}
