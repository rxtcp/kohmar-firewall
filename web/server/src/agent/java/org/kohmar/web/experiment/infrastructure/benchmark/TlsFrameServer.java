package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import org.jspecify.annotations.Nullable;
import tools.jackson.databind.node.JsonNodeFactory;

final class TlsFrameServer implements AutoCloseable {
    private static final int LIMIT = 1 << 20;
    private static final int TIMEOUT_MS = 5000;
    private static final int COMMAND_WAIT_MS = 750;
    private final SSLServerSocket listener;
    private final Certificate client;
    private final PollServer handler;
    private final Thread worker;
    private final List<String> errors = new ArrayList<>();
    private volatile @Nullable SSLSocket active;
    private volatile boolean closed;

    TlsFrameServer(SSLContext tls, String address, Certificate client, PollServer handler) throws IOException {
        this.client = client;
        this.handler = handler;
        listener = (SSLServerSocket) tls.getServerSocketFactory().createServerSocket();
        try {
            listener.setNeedClientAuth(true);
            listener.bind(new InetSocketAddress(address, 0), 1);
        } catch (IOException | RuntimeException failure) {
            listener.close();
            throw failure;
        }
        worker = Thread.ofPlatform().daemon().name("benchmark-tls-frames").start(this::listen);
    }

    int port() { return listener.getLocalPort(); }

    List<String> errors() { return List.copyOf(errors); }

    private void listen() {
        int session = 0;
        while (!closed) {
            try (var socket = (SSLSocket) listener.accept()) {
                active = socket;
                if (closed) return;
                socket.setSoTimeout(TIMEOUT_MS);
                socket.setTcpNoDelay(true);
                socket.startHandshake();
                if (!client.equals(socket.getSession().getPeerCertificates()[0])) throw new IOException("peer_certificate");
                serve(socket, ++session);
            } catch (SocketTimeoutException timedOut) {
                recordError("timeout");
            } catch (IllegalArgumentException | IOException failure) {
                var reason = failure.getMessage();
                recordError(reason != null && reason.matches("[a-z_]{1,32}") ? reason : "io_error");
            } finally {
                active = null;
            }
        }
    }

    private void recordError(String reason) {
        if (!closed && errors.size() < 64) errors.add(reason);
    }

    private void serve(SSLSocket socket, int session) throws IOException {
        var input = socket.getInputStream();
        var output = socket.getOutputStream();
        var context = socket.getSession();
        var connection = JsonNodeFactory.instance.objectNode().put("protocol", "tcp").put("framing", "uint32be:protobuf-v1")
                .put("session", session).put("command_wait_ms", COMMAND_WAIT_MS)
                .put("client", socket.getInetAddress().getHostAddress()).put("client_port", socket.getPort())
                .put("server", socket.getLocalAddress().getHostAddress()).put("server_port", socket.getLocalPort())
                .put("tls", context.getProtocol()).put("cipher", context.getCipherSuite());
        while (!closed) {
            var body = read(socket, input);
            if (body == null) return;
            var trace = connection.deepCopy().put("request_frame_bytes", Integer.toString(body.length + Integer.BYTES));
            var reply = handler.streamMessage(body, trace);
            if (reply.length < 2 || reply.length > LIMIT) throw new IOException("body_limit");
            byte[] frame = ByteBuffer.allocate(Integer.BYTES + reply.length).putInt(reply.length).put(reply).array();
            if (trace.path("split_reply").asBoolean()) {
                writeFragments(output, frame);
            } else {
                output.write(frame);
                output.flush();
            }
            handler.record(trace.put("response_frame_bytes", Integer.toString(frame.length))
                    .put("request_sha256", PollServer.digest(body)).put("response_sha256", PollServer.digest(reply)));
            handler.pauseReads(trace);
        }
    }

    private static void writeFragments(OutputStream output, byte[] frame) throws IOException {
        int offset = 0;
        try {
            for (int length : new int[]{1, 3, 1, frame.length - 5}) {
                output.write(frame, offset, length);
                output.flush();
                offset += length;
                if (offset < frame.length) Thread.sleep(25);
            }
        } catch (InterruptedException stopped) {
            Thread.currentThread().interrupt();
            throw new IOException("interrupted", stopped);
        }
    }

    private static byte @Nullable [] read(SSLSocket socket, InputStream input) throws IOException {
        socket.setSoTimeout(0);
        int first = input.read();
        if (first < 0) return null;
        long end = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(TIMEOUT_MS);
        var header = new byte[Integer.BYTES];
        header[0] = (byte) first;
        fill(socket, input, header, 1, end, "truncated_header");
        int length = ByteBuffer.wrap(header).getInt();
        if (length < 2 || length > LIMIT) throw new IOException("body_limit");
        var version = new byte[2];
        fill(socket, input, version, 0, end, "truncated_body");
        if (version[0] != 8 || version[1] != 1) throw new IOException("protocol_version");
        var body = new byte[length];
        System.arraycopy(version, 0, body, 0, version.length);
        fill(socket, input, body, version.length, end, "truncated_body");
        return body;
    }

    private static void fill(SSLSocket socket, InputStream input, byte[] target, int offset,
                             long end, String truncated) throws IOException {
        while (offset < target.length) {
            long remaining = end - System.nanoTime();
            if (remaining <= 0) throw new SocketTimeoutException("timeout");
            socket.setSoTimeout((int) Math.max(1, TimeUnit.NANOSECONDS.toMillis(remaining)));
            int count = input.read(target, offset, target.length - offset);
            if (count < 0) throw new EOFException(truncated);
            offset += count;
        }
    }

    @Override public void close() throws IOException {
        closed = true;
        worker.interrupt();
        try (listener; var socket = active) {
            // Closing the listener and active connection releases accept and incomplete frames.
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
