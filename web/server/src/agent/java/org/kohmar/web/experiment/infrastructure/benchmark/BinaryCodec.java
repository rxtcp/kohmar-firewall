package org.kohmar.web.experiment.infrastructure.benchmark;

import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import org.jspecify.annotations.Nullable;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

final class BinaryCodec implements Codec {
    private static final int MAGIC = 0x0137304b;
    private static final int PREFIX_BYTES = 60;
    private static final int MAX_VALUE = 65536;
    private static final int MAX_FIELDS = 16;
    private static final List<String> HEADER_TEXT = List.of("source_id", "stream_id", "correlation_id");
    private static final List<String> CORPORA = List.of("", "empty", "bytes", "snapshot", "alert", "command",
            "command_result", "policy", "som");
    private static final JsonNodeFactory JSON = JsonNodeFactory.instance;
    private enum Type {
        TEXT(1), BYTES(2), U64(3), I32(4), BOOL(5), WEIGHTS(6);
        private final int code;
        Type(int code) { this.code = code; }
    }
    private record Spec(String name, Type type) {}
    private static final List<Spec> FIELDS = List.of(new Spec("", Type.TEXT),
            new Spec("alert_id", Type.U64), new Spec("capture_active", Type.BOOL), new Spec("column", Type.I32),
            new Spec("command_id", Type.TEXT), new Spec("cpu_milli_pct", Type.I32), new Spec("detector", Type.TEXT),
            new Spec("enabled", Type.BOOL), new Spec("expected_version", Type.U64), new Spec("hex", Type.BYTES),
            new Spec("label", Type.TEXT), new Spec("packets", Type.U64), new Spec("pad", Type.TEXT),
            new Spec("policy_action", Type.TEXT), new Spec("priority", Type.I32), new Spec("row", Type.I32),
            new Spec("rule_id", Type.I32), new Spec("score_milli", Type.I32), new Spec("status", Type.TEXT),
            new Spec("type", Type.TEXT), new Spec("version", Type.U64), new Spec("weights_milli", Type.WEIGHTS));

    private record EncodedField(int id, byte[] bytes) {}
    private record Input(int version, int corpus, long sequence, int payload, int actual, byte[] hash,
                         List<byte[]> strings, List<EncodedField> entries, int size) {}

    private @Nullable Input input;
    private byte[] output = new byte[0];

    @Override public String id() { return "K07"; }

    private static ByteBuffer littleEndian(byte[] bytes) { return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN); }

    private static byte[] value(Type type, JsonNode logical) {
        return switch (type) {
            case TEXT -> logical.asText().getBytes(StandardCharsets.UTF_8);
            case BYTES -> HexFormat.of().parseHex(logical.asText());
            case U64 -> littleEndian(new byte[8]).putLong(Long.parseUnsignedLong(logical.asText())).array();
            case I32 -> littleEndian(new byte[4]).putInt(logical.asInt()).array();
            case BOOL -> new byte[] {(byte) (logical.asBoolean() ? 1 : 0)};
            case WEIGHTS -> {
                var bytes = littleEndian(new byte[8 * 4]);
                for (var item : logical) bytes.putInt(item.asInt());
                yield bytes.array();
            }
        };
    }

    @Override public void prepare(ObjectNode logical) {
        int corpus = CORPORA.indexOf(logical.path("corpus").asText());
        if (corpus < 1) throw new RejectedInput("binary_corpus");
        var strings = HEADER_TEXT.stream().map(field -> logical.path(field).asText().getBytes(StandardCharsets.UTF_8)).toList();
        int total = PREFIX_BYTES + 1;
        for (byte[] string : strings) total += 2 + string.length;
        var body = logical.path("body");
        var entries = new ArrayList<EncodedField>();
        for (int id = 1; id < FIELDS.size(); id++) {
            var spec = FIELDS.get(id);
            if (body.has(spec.name())) {
                var bytes = value(spec.type(), body.path(spec.name()));
                entries.add(new EncodedField(id, bytes));
                total += 6 + bytes.length;
            }
        }
        if (entries.size() != body.size()) throw new RejectedInput("binary_field");
        input = new Input(logical.path("schema_version").asInt(), corpus, Long.parseUnsignedLong(logical.path("sequence").asText()),
                logical.path("payload_bytes").asInt(), logical.path("actual_bytes").asInt(),
                HexFormat.of().parseHex(logical.path("content_sha256").asText()), strings, entries, total);
    }

    @Override public Frame encode(boolean reuse) {
        var value = Objects.requireNonNull(input);
        if (!reuse || output.length < value.size()) output = new byte[value.size()];
        var buffer = littleEndian(output);
        buffer.putInt(MAGIC).putInt(value.size()).put((byte) value.version()).put((byte) value.corpus()).putShort((short) 0);
        buffer.putLong(value.sequence()).putInt(value.payload()).putInt(value.actual()).put(value.hash());
        for (byte[] string : value.strings()) buffer.putShort((short) string.length).put(string);
        buffer.put((byte) value.entries().size());
        for (var field : value.entries()) {
            buffer.put((byte) field.id()).put((byte) FIELDS.get(field.id()).type().code);
            buffer.putInt(field.bytes().length).put(field.bytes());
        }
        return new Frame(output, buffer.position());
    }

    private static ByteBuffer take(ByteBuffer frame, int length) {
        if (length < 0 || length > frame.remaining()) throw new RejectedInput("binary_length");
        var slice = frame.slice(frame.position(), length).order(ByteOrder.LITTLE_ENDIAN);
        frame.position(frame.position() + length);
        return slice;
    }

    private static String text(ByteBuffer bytes) {
        try {
            return StandardCharsets.UTF_8.newDecoder().decode(bytes).toString();
        } catch (CharacterCodingException invalid) {
            throw new RejectedInput("binary_text");
        }
    }

    private static String hex(ByteBuffer bytes) {
        return HexFormat.of().formatHex(bytes.array(), bytes.arrayOffset() + bytes.position(), bytes.arrayOffset() + bytes.limit());
    }

    private static JsonNode value(Type type, ByteBuffer bytes) {
        if (type == Type.TEXT) return JSON.textNode(text(bytes));
        if (type == Type.BYTES) return JSON.textNode(hex(bytes));
        var result = switch (type) {
            case U64 -> JSON.textNode(Long.toUnsignedString(bytes.getLong()));
            case I32 -> JSON.numberNode(bytes.getInt());
            case BOOL -> {
                byte flag = bytes.get();
                if (flag < 0 || flag > 1) throw new RejectedInput("binary_bool");
                yield JSON.booleanNode(flag == 1);
            }
            case WEIGHTS -> {
                var weights = JSON.arrayNode();
                for (int i = 0; i < 8; i++) weights.add(bytes.getInt());
                yield weights;
            }
            default -> throw new RejectedInput("binary_type");
        };
        if (bytes.hasRemaining()) throw new RejectedInput("binary_length");
        return result;
    }

    private static ObjectNode extract(byte[] bytes) {
        var frame = littleEndian(bytes);
        try {
            if (frame.getInt() != MAGIC) throw new RejectedInput("binary_version");
            if (frame.getInt() != bytes.length) throw new RejectedInput("binary_length");
            int version = Byte.toUnsignedInt(frame.get());
            int corpus = Byte.toUnsignedInt(frame.get());
            if (corpus == 0 || corpus >= CORPORA.size() || frame.getShort() != 0) throw new RejectedInput("binary_header");
            var result = JSON.objectNode().put("schema_version", version).put("corpus", CORPORA.get(corpus))
                    .put("sequence", Long.toUnsignedString(frame.getLong())).put("payload_bytes", Integer.toUnsignedLong(frame.getInt()))
                    .put("actual_bytes", Integer.toUnsignedLong(frame.getInt())).put("content_sha256", hex(take(frame, 32)));
            for (String name : HEADER_TEXT) result.put(name, text(take(frame, Short.toUnsignedInt(frame.getShort()))));
            int count = Byte.toUnsignedInt(frame.get());
            if (count > MAX_FIELDS) throw new RejectedInput("binary_length");
            var body = result.putObject("body");
            int previous = 0;
            for (int index = 0; index < count; index++) {
                int id = Byte.toUnsignedInt(frame.get());
                if (id <= previous || id >= FIELDS.size()) throw new RejectedInput("binary_field");
                previous = id;
                var spec = FIELDS.get(id);
                if (Byte.toUnsignedInt(frame.get()) != spec.type().code) throw new RejectedInput("binary_type");
                int length = frame.getInt();
                if (length > MAX_VALUE) throw new RejectedInput("binary_length");
                body.set(spec.name(), value(spec.type(), take(frame, length)));
            }
            if (frame.hasRemaining()) throw new RejectedInput("binary_length");
            return result;
        } catch (BufferUnderflowException invalid) {
            throw new RejectedInput("binary_length");
        }
    }

    @Override public int materialize(byte[] frame) { return extract(frame).path("content_sha256").asText().charAt(0); }

    @Override public byte[] logical(byte[] frame) { return Contract.canonical(extract(frame)); }
}
