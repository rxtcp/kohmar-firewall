package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Arrays;
import java.util.Objects;
import java.util.ServiceLoader;
import org.kohmar.web.experiment.infrastructure.benchmark.Codec.RejectedInput;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

public final class CodecTool {
    private static final int LIMIT = 262144;

    private CodecTool() {}

    private static byte[] read(String file) throws IOException {
        try (var input = Files.newInputStream(Path.of(file))) {
            var data = input.readNBytes(LIMIT + 1);
            if (data.length == 0 || data.length > LIMIT) throw new RejectedInput("frame_size");
            return data;
        }
    }

    private static ObjectNode checked(Contract contract, byte[] data) {
        ObjectNode logical;
        try {
            logical = contract.read("message", data);
        } catch (IllegalArgumentException rejection) {
            // Contract diagnostics include field paths, which can contain input keys.
            var diagnostic = Objects.toString(rejection.getMessage(), "");
            int separator = diagnostic.indexOf(' ');
            throw new RejectedInput(separator > 0 ? diagnostic.substring(0, separator) : "invalid_codec_input");
        }
        var corpus = logical.path("corpus").asText();
        if (!corpus.equals("empty") && !corpus.equals("bytes") && logical.path("payload_bytes").asInt() < 128)
            throw new RejectedInput("payload_size");
        return logical;
    }

    private static Codec load(String id) {
        return switch (id) {
            case "K01" -> new JsonCodec();
            case "K03" -> loadOptional("MessagePackCodec");
            case "K04" -> loadOptional("CborCodec");
            case "K05" -> loadOptional("FlatBuffersCodec");
            case "K06" -> loadOptional("CapnpCodec");
            case "K07" -> new BinaryCodec();
            default -> ServiceLoader.load(Codec.class).stream().map(ServiceLoader.Provider::get)
                    .filter(candidate -> candidate.id().equals(id)).findFirst()
                    .orElseThrow(() -> new IllegalArgumentException("codec"));
        };
    }

    private static Codec loadOptional(String name) {
        try {
            var provider = Class.forName(CodecTool.class.getPackageName() + "." + name);
            return provider.asSubclass(Codec.class).getConstructor().newInstance();
        } catch (ReflectiveOperationException | LinkageError unavailable) {
            throw new RejectedInput("codec");
        }
    }

    private static void probe(Codec codec) throws IOException {
        var sample = Inputs.message(42, 0, 0, "alert", 256);
        codec.prepare(sample);
        var owned = codec.encode(false).copy();
        if (codec.supportsInspection()) {
            var other = Inputs.message(42, 0, 1, "bytes", 4096);
            codec.prepare(other);
            if (!Arrays.equals(codec.logical(codec.encode(true).copy()), Contract.canonical(other)))
                throw new RejectedInput("buffer_lifetime");
        }
        if (!Arrays.equals(codec.logical(owned), Contract.canonical(sample)))
            throw new RejectedInput("roundtrip");
    }

    private static byte[] apply(String id, String action) throws IOException {
        Codec codec = load(id);
        var contract = new Contract(read("schema.json"));
        var data = read("input.bin");
        if (action.equals("channel-send") || action.equals("channel-receive"))
            return CodecChannel.exchange(codec, action.equals("channel-send"), data, checked(contract, read("source.json")),
                    new ObjectMapper().readTree(read("channel.json")));
        if (action.equals("encode")) {
            codec.prepare(checked(contract, data));
            var frame = codec.encode(false);
            return frame.copy();
        }
        if (id.equals("K01")) checked(contract, data);
        var logical = checked(contract, codec.logical(data));
        if (action.equals("decode")) return Contract.canonical(logical);
        if (!action.equals("measure") || !logical.equals(checked(contract, read("source.json"))))
            throw new IllegalArgumentException("input_mismatch");
        codec.prepare(logical);
        return CodecMeasurement.measure(codec, id, data, logical);
    }

    public static void main(String[] args) {
        try {
            if (args.length != 2) throw new IllegalArgumentException("arguments");
            if (args[1].equals("probe")) {
                probe(load(args[0]));
                return;
            }
            if (!args[1].equals("channel-send") && !args[1].equals("channel-receive")) System.out.println("ready");
            var result = apply(args[0], args[1]);
            if (result.length == 0 || result.length > LIMIT) throw new RejectedInput("frame_size");
            Files.write(Path.of("output.bin"), result, StandardOpenOption.CREATE_NEW);
        } catch (RejectedInput invalid) {
            System.err.println(invalid.getMessage());
            System.exit(2);
        } catch (IllegalArgumentException | IOException | JacksonException invalid) {
            System.err.println("invalid_codec_input");
            System.exit(2);
        }
    }
}
