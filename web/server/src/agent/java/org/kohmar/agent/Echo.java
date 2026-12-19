package org.kohmar.agent;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HexFormat;

final class Echo implements AutoCloseable {
    private final Socket socket = new Socket();
    private final MessageDigest sent = sha();
    private final MessageDigest received = sha();
    private int transmissions;
    private int receipts;
    private int verified;
    private String nonce = "";

    private static MessageDigest sha() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    static String digest(byte[] bytes) {
        return HexFormat.of().formatHex(sha().digest(bytes));
    }

    void link(String parameter) throws IOException {
        var fields = parameter.split(":");
        if (fields.length != 2 || !fields[1].matches("[0-9a-f]{64}")) throw new IOException("link");
        nonce = fields[1];
        socket.connect(new InetSocketAddress("127.0.0.1", Integer.parseInt(fields[0])), 500);
        socket.setSoTimeout(500);
        socket.setTcpNoDelay(true);
    }

    void exchange(String key) throws IOException {
        var input = socket.getInputStream();
        var output = socket.getOutputStream();
        byte[] mine = sha().digest((nonce + key + "java").getBytes(StandardCharsets.US_ASCII));
        byte[] other = sha().digest((nonce + key + "cpp").getBytes(StandardCharsets.US_ASCII));
        output.write(mine);
        transmissions++;
        if (!Arrays.equals(input.readNBytes(32), other)) throw new IOException("payload");
        receipts++;
        output.write(other);
        if (!Arrays.equals(input.readNBytes(32), mine)) throw new IOException("echo");
        sent.update(mine);
        received.update(other);
        verified++;
    }

    void reset() {
        sent.reset();
        received.reset();
        transmissions = 0;
        receipts = 0;
        verified = 0;
    }

    String report() {
        return transmissions + " " + receipts + " " + verified + " " + HexFormat.of().formatHex(sent.digest()) + " " + HexFormat.of().formatHex(received.digest());
    }

    @Override
    public void close() throws IOException {
        socket.close();
    }
}
