package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import org.msgpack.core.MessagePack;
import org.msgpack.core.MessagePackException;
import org.msgpack.core.MessagePacker;
import org.msgpack.core.MessageUnpacker;
import org.msgpack.value.Value;
import org.msgpack.value.ValueFactory;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

public final class MessagePackCodec implements Codec {
    private static final int MAX_FRAME = 262144;
    private static final int MAX_ITEMS = 16;
    private static final int MAX_DEPTH = 4;
    private static final Set<String> UNSIGNED = Set.of("sequence", "packets", "alert_id", "version");
    private static final JsonNodeFactory JSON = JsonNodeFactory.instance;
    private Value message = ValueFactory.newMap(Map.of());
    private FrameBuffer buffer = new FrameBuffer();
    private MessagePacker writer = MessagePack.newDefaultPacker(buffer);

    private static final class FrameBuffer extends ByteArrayOutputStream {
        Frame frame() { return new Frame(buf, count); }
    }

    @Override public String id() { return "K03"; }

    private static Value value(JsonNode node, String field) {
        if (node instanceof ObjectNode object) {
            var entries = new ArrayList<>(object.properties());
            entries.sort(Map.Entry.comparingByKey());
            var map = new LinkedHashMap<Value, Value>();
            for (var entry : entries) map.put(ValueFactory.newString(entry.getKey()), value(entry.getValue(), entry.getKey()));
            return ValueFactory.newMap(map);
        }
        if (node.isArray()) {
            var items = new ArrayList<Value>(node.size());
            for (var item : node) items.add(value(item, ""));
            return ValueFactory.newArray(items);
        }
        if (node.isBoolean()) return ValueFactory.newBoolean(node.asBoolean());
        if (node.isIntegralNumber()) return ValueFactory.newInteger(node.asLong());
        if (!node.isTextual()) throw new RejectedInput("messagepack_type");
        if (UNSIGNED.contains(field)) return ValueFactory.newInteger(new BigInteger(node.asText()));
        if (field.equals("hex")) return ValueFactory.newBinary(HexFormat.of().parseHex(node.asText()));
        return ValueFactory.newString(node.asText());
    }

    @Override public void prepare(ObjectNode value) {
        message = value(value, "");
    }

    @Override public Frame encode(boolean reuse) throws IOException {
        if (reuse) buffer.reset();
        else {
            buffer = new FrameBuffer();
            writer = MessagePack.newDefaultPacker(buffer);
        }
        writer.packValue(message);
        writer.flush();
        return buffer.frame();
    }

    private static int bounded(int size, int max) {
        if (size < 0 || size > max) throw new RejectedInput("messagepack_limit");
        return size;
    }

    private static String text(MessageUnpacker reader) throws IOException {
        var buffer = ByteBuffer.wrap(reader.readPayload(bounded(reader.unpackRawStringHeader(), MAX_FRAME)));
        return StandardCharsets.UTF_8.newDecoder().decode(buffer).toString();
    }

    private static JsonNode read(MessageUnpacker reader, String field, int depth) throws IOException {
        if (depth > MAX_DEPTH) throw new RejectedInput("messagepack_limit");
        return switch (reader.getNextFormat().getValueType()) {
            case MAP -> {
                var result = JSON.objectNode();
                int size = bounded(reader.unpackMapHeader(), MAX_ITEMS);
                for (int i = 0; i < size; i++) {
                    var key = text(reader);
                    if (result.has(key)) throw new RejectedInput("duplicate");
                    result.set(key, read(reader, key, depth + 1));
                }
                yield result;
            }
            case ARRAY -> {
                var result = JSON.arrayNode();
                int size = bounded(reader.unpackArrayHeader(), MAX_ITEMS);
                for (int i = 0; i < size; i++) result.add(read(reader, "", depth + 1));
                yield result;
            }
            case BOOLEAN -> JSON.booleanNode(reader.unpackBoolean());
            case INTEGER -> {
                if (!UNSIGNED.contains(field)) yield JSON.numberNode(reader.unpackLong());
                var number = reader.unpackBigInteger();
                if (number.signum() < 0) throw new RejectedInput("u64");
                yield JSON.textNode(number.toString());
            }
            case STRING -> JSON.textNode(text(reader));
            case BINARY -> {
                if (!field.equals("hex")) throw new RejectedInput("messagepack_binary");
                yield JSON.textNode(HexFormat.of().formatHex(reader.readPayload(bounded(reader.unpackBinaryHeader(), MAX_FRAME))));
            }
            default -> throw new RejectedInput("messagepack_type");
        };
    }

    private static ObjectNode parse(byte[] frame) throws IOException {
        try (var reader = MessagePack.newDefaultUnpacker(frame)) {
            var result = read(reader, "", 1);
            if (!(result instanceof ObjectNode object) || reader.hasNext()) throw new RejectedInput("messagepack");
            return object;
        } catch (MessagePackException invalid) {
            throw new RejectedInput("messagepack");
        }
    }

    @Override public int materialize(byte[] frame) throws IOException {
        var checksum = parse(frame).path("content_sha256").asText();
        if (checksum.length() != 64) throw new RejectedInput("checksum");
        return checksum.charAt(0);
    }

    @Override public byte[] logical(byte[] frame) throws IOException {
        var object = parse(frame);
        try (var normalized = MessagePack.newDefaultBufferPacker()) {
            normalized.packValue(value(object, ""));
            if (!Arrays.equals(frame, normalized.toByteArray())) throw new RejectedInput("noncanonical_messagepack");
        }
        return Contract.canonical(object);
    }
}
