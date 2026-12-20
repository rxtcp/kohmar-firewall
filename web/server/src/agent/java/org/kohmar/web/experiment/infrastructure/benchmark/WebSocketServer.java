package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.Certificate;
import java.util.Base64;
import java.util.HashMap;
import java.util.Locale;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import org.jspecify.annotations.Nullable;
import tools.jackson.databind.node.ObjectNode;

/** One authenticated operator-owned stream. Never dispatch a partial message. */
final class WebSocketServer implements AutoCloseable {
    private static final int LIMIT = 1 << 20;
    private static final String MAGIC = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    private final SSLServerSocket listener;
    private final Certificate client;
    private final int opcode;
    private final Thread worker;
    private final PollServer handler;
    private volatile @Nullable SSLSocket active;
    private volatile boolean stopped;

    WebSocketServer(SSLContext tls, String address, Certificate client, int opcode, PollServer handler) throws IOException {
        this.client = client;
        this.opcode = opcode;
        this.handler = handler;
        listener = (SSLServerSocket) tls.getServerSocketFactory().createServerSocket();
        listener.setNeedClientAuth(true);
        listener.bind(new InetSocketAddress(address, 0), 1);
        worker = Thread.ofPlatform().daemon().name("benchmark-websocket").start(this::listen);
    }

    int port() { return listener.getLocalPort(); }

    private void listen() {
        int session = 0;
        while (!stopped) {
            try (var socket = (SSLSocket) listener.accept()) {
                active = socket;
                if (stopped) return;
                socket.setSoTimeout(5000);
                socket.setTcpNoDelay(true);
                socket.startHandshake();
                if (!client.equals(socket.getSession().getPeerCertificates()[0])) continue;
                var input = new DataInputStream(socket.getInputStream());
                var output = new DataOutputStream(socket.getOutputStream());
                upgrade(input, output);
                serve(socket, input, output, ++session);
            } catch (IOException | IllegalArgumentException rejected) {
                // A failed peer or an incomplete message belongs only to this session.
                if (listener.isClosed()) return;
            } finally {
                active = null;
            }
        }
    }

    private static String accept(String key) throws IOException {
        try {
            var hash = MessageDigest.getInstance("SHA-1");
            return Base64.getEncoder().encodeToString(hash.digest((key + MAGIC).getBytes(StandardCharsets.US_ASCII)));
        } catch (NoSuchAlgorithmException unavailable) {
            throw new IOException(unavailable);
        }
    }

    private static void upgrade(DataInputStream input, DataOutputStream output) throws IOException {
        var request = new StringBuilder();
        while (request.length() < 16384) {
            request.append((char) input.readUnsignedByte());
            if (request.length() >= 4 && request.substring(request.length() - 4).equals("\r\n\r\n")) break;
        }
        var lines = request.toString().split("\r\n");
        if (request.length() >= 16384 || !lines[0].equals("GET /benchmark/v1/stream HTTP/1.1"))
            throw new IOException("route");
        var headers = new HashMap<String, String>();
        for (int i = 1; i < lines.length; i++) {
            var parts = lines[i].split(":", 2);
            if (parts.length != 2 || headers.put(parts[0].toLowerCase(Locale.ROOT), parts[1].trim()) != null)
                throw new IOException("header");
        }
        String key = headers.getOrDefault("sec-websocket-key", "");
        if (!"websocket".equalsIgnoreCase(headers.get("upgrade")) || !"upgrade".equalsIgnoreCase(headers.get("connection"))
                || !"13".equals(headers.get("sec-websocket-version")) || !headers.containsKey("host")
                || Base64.getDecoder().decode(key).length != 16) throw new IOException("upgrade");
        output.writeBytes("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                + "Sec-WebSocket-Accept: " + accept(key) + "\r\n\r\n");
        output.flush();
    }

    private static int send(DataOutputStream output, int type, byte[] payload) throws IOException {
        int length = payload.length;
        if (length > LIMIT) throw new IOException("response_limit");
        var buffer = ByteBuffer.allocate(length + 10);
        buffer.put((byte) (128 | type));
        if (length < 126) buffer.put((byte) length);
        else if (length < 65536) buffer.put((byte) 126).putShort((short) length);
        else buffer.put((byte) 127).putLong(length);
        buffer.put(payload);
        output.write(buffer.array(), 0, buffer.position());
        output.flush();
        return buffer.position();
    }

    private void serve(SSLSocket socket, DataInputStream input, DataOutputStream output, int session) throws IOException {
        var body = new ByteArrayOutputStream();
        int fragments = 0;
        int controls = 0;
        int bytes = 0;
        while (!stopped) {
            int header = input.readUnsignedByte();
            int type = header & 15;
            boolean last = (header & 128) != 0;
            int marker = input.readUnsignedByte();
            if ((header & 112) != 0 || marker < 128) throw new IOException("unmasked_or_reserved");
            int shortLength = marker & 127;
            long length = shortLength;
            if (shortLength == 126) length = input.readUnsignedShort();
            if (shortLength == 127) length = input.readLong();
            if ((shortLength == 126 && length < 126) || (shortLength == 127 && length < 65536)
                    || length > LIMIT - body.size() || (type >= 8 && (!last || length > 125)))
                throw new IOException("length");
            byte[] mask = new byte[4];
            input.readFully(mask);
            var part = new byte[(int) length];
            input.readFully(part);
            for (int i = 0; i < part.length; i++) part[i] ^= mask[i % 4];
            if (type == 8) {
                if (part.length != 1) send(output, 8, part);
                return;
            }
            if (type == 9 || type == 10) {
                if (type == 9) send(output, 10, part);
                if (++controls > 128) throw new IOException("controls");
                continue;
            }
            if (type != (fragments == 0 ? opcode : 0) || ++fragments > 128) throw new IOException("opcode");
            bytes += (shortLength == 126 ? 8 : shortLength == 127 ? 14 : 6) + part.length;
            body.writeBytes(part);
            if (!last) continue;
            byte[] raw = body.toByteArray();
            if (opcode == 1) StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(raw));
            ObjectNode meta = handler.streamMetadata(socket, session, opcode, bytes, fragments, controls);
            var reply = handler.streamMessage(raw, meta);
            meta.put("response_frame_bytes", Integer.toString(send(output, opcode, reply)));
            handler.record(meta);
            handler.pauseReads(meta);
            body.reset();
            fragments = 0;
            controls = 0;
            bytes = 0;
        }
    }

    @Override public void close() throws IOException {
        stopped = true;
        listener.close();
        var current = active;
        if (current != null) current.close();
        worker.interrupt();
        try {
            worker.join(2000);
            if (worker.isAlive()) throw new IOException("stream_stop");
        } catch (InterruptedException stoppedWaiting) {
            Thread.currentThread().interrupt();
            throw new IOException(stoppedWaiting);
        }
    }
}
