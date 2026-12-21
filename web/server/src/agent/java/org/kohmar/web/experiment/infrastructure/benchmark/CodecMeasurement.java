package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

final class CodecMeasurement {
    private static final java.lang.management.ThreadMXBean THREADS = ManagementFactory.getThreadMXBean();
    private enum Operation { LOOP, ENCODE, ENCODE_REUSE, DECODE, VALIDATE, READ_FIELDS }
    private record Sample(Operation operation, int count, long elapsed, long allocated, long check) {}

    private CodecMeasurement() {}

    private static long allocated() {
        return THREADS instanceof com.sun.management.ThreadMXBean bean
                && bean.isThreadAllocatedMemorySupported() && bean.isThreadAllocatedMemoryEnabled()
                ? bean.getCurrentThreadAllocatedBytes() : -1;
    }

    private static Sample sample(Codec codec, Operation operation, Codec.Frame peer, int count) throws IOException {
        long check = 0;
        long before = allocated();
        long start = System.nanoTime();
        for (int i = 0; i < count; ++i) {
            long value = switch (operation) {
                case LOOP -> peer.token();
                case ENCODE, ENCODE_REUSE -> codec.encode(operation == Operation.ENCODE_REUSE).token();
                case DECODE -> codec.materialize(peer.data());
                case VALIDATE -> {
                    codec.validate(peer.data());
                    yield peer.length();
                }
                case READ_FIELDS -> codec.readFields(peer.data());
            };
            check = check * 31 + value;
        }
        long elapsed = System.nanoTime() - start;
        long after = allocated();
        return new Sample(operation, count, elapsed, before < 0 || after < 0 ? -1 : after - before, check);
    }

    private static byte[] serialize(List<Sample> samples, String id, int bytes) {
        var output = new ByteArrayOutputStream();
        for (var row : samples) {
            var data = JsonNodeFactory.instance.objectNode().put("language", "java").put("codec", id)
                    .put("operation", row.operation().name().toLowerCase(Locale.ROOT))
                    .put("phase", row.count() == 1 ? "cold" : "warm").put("encoded_bytes", bytes)
                    .put("objects", row.count()).put("elapsed_ns", Long.toString(row.elapsed()))
                    .put("check", Long.toUnsignedString(row.check()));
            if (row.allocated() < 0) data.putNull("allocated_bytes");
            else data.put("allocated_bytes", Long.toString(row.allocated()));
            output.writeBytes(Contract.canonical(data));
            output.write('\n');
        }
        return output.toByteArray();
    }

    static byte[] measure(Codec codec, String id, byte[] input, ObjectNode logical) throws IOException {
        int count = Math.clamp(524288 / input.length, 8, 1024);
        var peer = new Codec.Frame(input, input.length);
        var operations = codec.supportsInspection() ? Operation.values() : Arrays.copyOf(Operation.values(), 4);
        var samples = new ArrayList<Sample>(operations.length * 10);
        for (var op : operations) samples.add(sample(codec, op, peer, 1));
        var own = codec.encode(false);
        // A subsequent write may reuse and overwrite the frame's backing array.
        var bytes = own.copy();
        var cached = codec.encode(true);
        if (!Arrays.equals(bytes, cached.copy())
                || !Arrays.equals(codec.logical(bytes), Contract.canonical(logical)))
            throw new IllegalArgumentException("roundtrip");
        long start = System.nanoTime();
        do {
            for (var op : operations) {
                if (sample(codec, op, peer, count).elapsed() < 0) throw new IllegalArgumentException("clock");
            }
        } while (System.nanoTime() - start < 1_000_000_000L);
        System.out.println("measuring");
        for (int round = 0; round < 9; ++round) {
            for (int offset = 0; offset < operations.length; ++offset) {
                var op = operations[(round + offset) % operations.length];
                samples.add(sample(codec, op, peer, count));
            }
        }
        for (var row : samples) {
            long token = switch (row.operation()) {
                case LOOP -> peer.token();
                case ENCODE, ENCODE_REUSE -> new Codec.Frame(bytes, bytes.length).token();
                case DECODE -> logical.path("content_sha256").asText().charAt(0);
                case VALIDATE -> input.length;
                case READ_FIELDS -> Long.parseUnsignedLong(logical.path("sequence").asText())
                        ^ logical.path("payload_bytes").asLong() << 32 ^ logical.path("actual_bytes").asLong();
            };
            long checksum = 0;
            for (int i = 0; i < row.count(); ++i) checksum = checksum * 31 + token;
            if (checksum != row.check() || row.elapsed() < 0) throw new IllegalArgumentException("checksum");
        }
        return serialize(samples, id, bytes.length);
    }
}
