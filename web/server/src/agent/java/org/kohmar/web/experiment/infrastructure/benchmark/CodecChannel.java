package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import org.kohmar.web.experiment.infrastructure.benchmark.Codec.RejectedInput;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

final class CodecChannel {
    private record Sample(int sequence, long encode, long transfer) {}

    private CodecChannel() {}

    private static ArrayNode send(Codec codec, byte[] expected, DataInputStream input, DataOutputStream output,
                                  int warmup, int count, boolean encodeInside) throws IOException {
        var saved = new Codec.Frame(expected, expected.length);
        var samples = new ArrayList<Sample>(count);
        for (int sequence = 1; sequence <= warmup + count; sequence++) {
            long start = System.nanoTime();
            var frame = encodeInside ? codec.encode(true) : saved;
            long encoded = encodeInside ? System.nanoTime() : start;
            if (frame.length() != expected.length) throw new RejectedInput("channel_length");
            output.writeInt(Integer.reverseBytes(sequence));
            output.writeInt(Integer.reverseBytes(frame.length()));
            output.write(frame.data(), frame.offset(), frame.length());
            output.flush();
            int reply = Integer.reverseBytes(input.readInt());
            long delivered = System.nanoTime();
            if (reply != sequence) throw new RejectedInput("channel_sequence");
            if (sequence > warmup) samples.add(new Sample(sequence, encoded - start, delivered - encoded));
        }
        var rows = JsonNodeFactory.instance.arrayNode();
        for (var sample : samples) {
            rows.addObject().put("sequence", sample.sequence()).put("encode_ns", Long.toString(sample.encode()))
                    .put("transfer_ns", Long.toString(sample.transfer())).put("total_ns", Long.toString(sample.encode() + sample.transfer()));
        }
        return rows;
    }

    private static void receive(byte[] expected, DataInputStream input, DataOutputStream output, int count) throws IOException {
        var bytes = new byte[expected.length];
        for (int sequence = 1; sequence <= count; sequence++) {
            int received = Integer.reverseBytes(input.readInt());
            if (received != sequence) throw new RejectedInput("channel_sequence");
            if (Integer.reverseBytes(input.readInt()) != expected.length) throw new RejectedInput("channel_length");
            input.readFully(bytes);
            if (!Arrays.equals(expected, bytes)) throw new RejectedInput("channel_payload");
            output.writeInt(Integer.reverseBytes(sequence));
            output.flush();
        }
    }

    static byte[] exchange(Codec codec, boolean sender, byte[] peer, ObjectNode logical, JsonNode settings) throws IOException {
        var mode = settings.path("mode").asText();
        int warmup = settings.path("warmup").asInt(-1);
        int count = settings.path("count").asInt(-1);
        if (!settings.isObject() || settings.size() != 3 || (!mode.equals("prepared") && !mode.equals("inline"))
                || !settings.path("warmup").isIntegralNumber() || !settings.path("count").isIntegralNumber()
                || !settings.path("warmup").canConvertToInt() || !settings.path("count").canConvertToInt()
                || warmup < 0 || warmup > 64 || count < 1 || count > 1000) throw new RejectedInput("channel_settings");
        if (!Arrays.equals(codec.logical(peer), Contract.canonical(logical))) throw new RejectedInput("channel_payload");
        var input = new DataInputStream(new BufferedInputStream(new FileInputStream(FileDescriptor.in)));
        var output = new DataOutputStream(new BufferedOutputStream(new FileOutputStream(FileDescriptor.out)));
        var report = JsonNodeFactory.instance.objectNode().put("mode", mode).put("warmup", warmup)
                .put("count", count).put("bytes", peer.length);
        if (sender) {
            codec.prepare(logical);
            if (!Arrays.equals(codec.encode(false).copy(), peer)) throw new RejectedInput("channel_payload");
            report.set("samples", send(codec, peer, input, output, warmup, count, mode.equals("inline")));
        } else {
            receive(peer, input, output, warmup + count);
            report.put("delivered", warmup + count);
        }
        return Contract.canonical(report);
    }
}
