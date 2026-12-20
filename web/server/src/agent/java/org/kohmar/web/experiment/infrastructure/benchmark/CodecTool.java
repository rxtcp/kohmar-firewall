package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Arrays;
import java.util.ServiceLoader;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.node.ObjectNode;

public final class CodecTool {
    private static final int LIMIT = 262144;

    private CodecTool() {}

    private static final class InputSize extends IllegalArgumentException {
        private InputSize(String reason) {
            super(reason);
        }
    }

    private static byte[] read(String file) throws IOException {
        try (var input = Files.newInputStream(Path.of(file))) {
            var data = input.readNBytes(LIMIT + 1);
            if (data.length == 0 || data.length > LIMIT) throw new InputSize("frame_size");
            return data;
        }
    }

    private static ObjectNode checked(Contract contract, byte[] data) {
        var logical = contract.read("message", data);
        var corpus = logical.path("corpus").asText();
        if (!corpus.equals("empty") && !corpus.equals("bytes") && logical.path("payload_bytes").asInt() < 128)
            throw new InputSize("payload_size");
        return logical;
    }

    private static byte[] apply(String id, String action) throws IOException {
        Codec codec = switch (id) {
            case "K01" -> new JsonCodec();
            default -> ServiceLoader.load(Codec.class).stream().map(ServiceLoader.Provider::get)
                    .filter(candidate -> candidate.id().equals(id)).findFirst()
                    .orElseThrow(() -> new IllegalArgumentException("codec"));
        };
        var contract = new Contract(read("schema.json"));
        var data = read("input.bin");
        if (action.equals("encode")) {
            codec.prepare(checked(contract, data));
            var frame = codec.encode(false);
            return Arrays.copyOf(frame.data(), frame.length());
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
            System.out.println("ready");
            var result = apply(args[0], args[1]);
            if (result.length == 0 || result.length > LIMIT) throw new InputSize("frame_size");
            Files.write(Path.of("output.bin"), result, StandardOpenOption.CREATE_NEW);
        } catch (InputSize invalid) {
            System.err.println(invalid.getMessage());
            System.exit(2);
        } catch (IllegalArgumentException | IOException | JacksonException invalid) {
            System.err.println("invalid_codec_input");
            System.exit(2);
        }
    }
}
