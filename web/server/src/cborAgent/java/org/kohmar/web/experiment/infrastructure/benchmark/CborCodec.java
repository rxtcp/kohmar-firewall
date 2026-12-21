package org.kohmar.web.experiment.infrastructure.benchmark;

import com.upokecenter.cbor.CBOREncodeOptions;
import com.upokecenter.cbor.CBORException;
import com.upokecenter.cbor.CBORObject;
import com.upokecenter.numbers.EInteger;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Set;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

public final class CborCodec implements Codec {
    private static final int MAX_ITEMS = 16;
    private static final int MAX_DEPTH = 4;
    private static final Set<String> UNSIGNED = Set.of("sequence", "packets", "alert_id", "version", "expected_version");
    private static final JsonNodeFactory JSON = JsonNodeFactory.instance;
    private static final CBOREncodeOptions CANONICAL = CBOREncodeOptions.DefaultCtap2Canonical;
    private CBORObject message = CBORObject.NewMap();
    private FrameBuffer buffer = new FrameBuffer();

    private static final class FrameBuffer extends ByteArrayOutputStream {
        Frame frame() { return new Frame(buf, count); }
    }

    @Override public String id() { return "K04"; }

    private static CBORObject value(JsonNode node, String field) {
        if (node instanceof ObjectNode object) {
            var map = CBORObject.NewMap();
            for (var entry : object.properties()) map.Add(entry.getKey(), value(entry.getValue(), entry.getKey()));
            return map;
        }
        if (node.isArray()) {
            var array = CBORObject.NewArray();
            for (var item : node) array.Add(value(item, ""));
            return array;
        }
        if (node.isBoolean()) return CBORObject.FromObject(node.asBoolean());
        if (node.isIntegralNumber()) return CBORObject.FromObject(node.asLong());
        if (!node.isTextual()) throw new RejectedInput("cbor_type");
        if (UNSIGNED.contains(field)) return CBORObject.FromObject(EInteger.FromString(node.asText()));
        if (field.equals("hex")) return CBORObject.FromObject(HexFormat.of().parseHex(node.asText()));
        return CBORObject.FromObject(node.asText());
    }

    @Override public void prepare(ObjectNode value) {
        message = value(value, "");
    }

    @Override public Frame encode(boolean reuse) throws IOException {
        if (reuse) buffer.reset();
        else buffer = new FrameBuffer();
        message.WriteTo(buffer, CANONICAL);
        return buffer.frame();
    }

    private static JsonNode read(CBORObject value, String field, int depth) {
        if (value.isTagged() || depth > MAX_DEPTH) throw new RejectedInput("cbor_type");
        return switch (value.getType()) {
            case Map -> {
                if (value.size() > MAX_ITEMS) throw new RejectedInput("cbor_length");
                var result = JSON.objectNode();
                for (var key : value.getKeys()) result.set(key.AsString(), read(value.get(key), key.AsString(), depth + 1));
                yield result;
            }
            case Array -> {
                if (value.size() > MAX_ITEMS) throw new RejectedInput("cbor_length");
                var result = JSON.arrayNode();
                for (int i = 0; i < value.size(); i++) result.add(read(value.get(i), "", depth + 1));
                yield result;
            }
            case Boolean -> JSON.booleanNode(value.AsBoolean());
            case Integer -> {
                var number = value.AsEInteger();
                if (!UNSIGNED.contains(field)) yield JSON.numberNode(Long.parseLong(number.toString()));
                if (number.signum() < 0) throw new RejectedInput("u64");
                yield JSON.textNode(number.toString());
            }
            case TextString -> JSON.textNode(value.AsString());
            case ByteString -> {
                if (!field.equals("hex")) throw new RejectedInput("cbor_binary");
                yield JSON.textNode(HexFormat.of().formatHex(value.GetByteString()));
            }
            default -> throw new RejectedInput("cbor_type");
        };
    }

    private static ObjectNode parse(byte[] frame) {
        try {
            var result = read(CBORObject.DecodeFromBytes(frame, CANONICAL), "", 1);
            if (!(result instanceof ObjectNode object)) throw new RejectedInput("cbor");
            return object;
        } catch (CBORException | IllegalStateException invalid) {
            throw new RejectedInput("cbor");
        }
    }

    @Override public int materialize(byte[] frame) {
        var checksum = parse(frame).path("content_sha256").asText();
        if (checksum.length() != 64) throw new RejectedInput("checksum");
        return checksum.charAt(0);
    }

    @Override public byte[] logical(byte[] frame) {
        var object = parse(frame);
        if (!Arrays.equals(frame, value(object, "").EncodeToBytes(CANONICAL)))
            throw new RejectedInput("noncanonical_cbor");
        return Contract.canonical(object);
    }
}
