package org.kohmar.web.experiment.infrastructure.benchmark;

import com.google.protobuf.ByteString;
import com.google.protobuf.CodedOutputStream;
import com.google.protobuf.Descriptors.EnumValueDescriptor;
import com.google.protobuf.Descriptors.FieldDescriptor;
import com.google.protobuf.InvalidProtocolBufferException;
import com.google.protobuf.Message;
import java.io.IOException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import org.kohmar.agent.proto.Messages.Envelope;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

public final class ProtoCodec implements Codec {
    private Envelope message = Envelope.getDefaultInstance();
    private byte[] buffer = new byte[0];

    @Override public String id() { return "K02"; }

    // Only the preflight mapping needs descriptors. Timed calls use the generated message.
    private static void populate(Message.Builder builder, ObjectNode source) {
        for (var entry : source.properties()) {
            String key = entry.getKey();
            if (key.equals("corpus")) continue;
            if (key.equals("body")) key = source.path("corpus").asText();
            var field = builder.getDescriptorForType().findFieldByName(key);
            if (field == null) throw new IllegalArgumentException("field");
            var value = entry.getValue();
            if (field.isRepeated()) {
                for (var item : value) builder.addRepeatedField(field, item.asInt());
                continue;
            }
            Object mapped = switch (field.getType()) {
                case MESSAGE -> {
                    var child = builder.newBuilderForField(field);
                    populate(child, (ObjectNode) value);
                    yield child.build();
                }
                case UINT64 -> Long.parseUnsignedLong(value.asText());
                case UINT32, SINT32 -> value.asInt();
                case BOOL -> value.asBoolean();
                case ENUM -> {
                    var option = field.getEnumType().findValueByName(value.asText().toUpperCase(Locale.ROOT));
                    if (option == null) throw new RejectedInput("enum");
                    yield option;
                }
                case BYTES -> ByteString.copyFrom(HexFormat.of().parseHex(value.asText()));
                case STRING -> value.asText();
                default -> throw new IllegalArgumentException("type");
            };
            builder.setField(field, mapped);
        }
    }

    private static ObjectNode extract(Message input) {
        var result = JsonNodeFactory.instance.objectNode();
        for (var entry : input.getAllFields().entrySet()) {
            FieldDescriptor field = entry.getKey();
            var key = field.getName();
            Object value = entry.getValue();
            if (field.isRepeated()) {
                var array = result.putArray(key);
                for (Object weight : (List<?>) value) array.add((int) weight);
                continue;
            }
            switch (field.getType()) {
                case MESSAGE -> result.put("corpus", key).set("body", extract((Message) value));
                case UINT64 -> result.put(key, Long.toUnsignedString((long) value));
                case UINT32 -> result.put(key, Integer.toUnsignedLong((int) value));
                case SINT32 -> result.put(key, (int) value);
                case BOOL -> result.put(key, (boolean) value);
                case ENUM -> result.put(key, ((EnumValueDescriptor) value).getName().toLowerCase(Locale.ROOT));
                case BYTES -> result.put(key, HexFormat.of().formatHex(((ByteString) value).toByteArray()));
                case STRING -> result.put(key, (String) value);
                default -> throw new IllegalArgumentException("type");
            }
        }
        return result;
    }

    private static Envelope build(ObjectNode logical) {
        var builder = Envelope.newBuilder();
        populate(builder, logical);
        return builder.build();
    }

    @Override public void prepare(ObjectNode value) {
        message = build(value);
    }

    @Override public Frame encode(boolean reuse) throws IOException {
        int length = message.getSerializedSize();
        if (length > 262144) throw new IllegalArgumentException("size");
        if (!reuse || buffer.length < length) buffer = new byte[length];
        var stream = CodedOutputStream.newInstance(buffer, 0, length);
        message.writeTo(stream);
        stream.checkNoSpaceLeft();
        return new Frame(buffer, length);
    }

    private static Envelope parse(byte[] frame) {
        try {
            return Envelope.parseFrom(frame);
        } catch (InvalidProtocolBufferException invalid) {
            throw new RejectedInput("protobuf");
        }
    }

    @Override public int materialize(byte[] frame) {
        var parsed = parse(frame);
        if (parsed.getContentSha256().length() != 64) throw new RejectedInput("checksum");
        return parsed.getContentSha256().charAt(0);
    }

    @Override public byte[] logical(byte[] frame) {
        var logical = extract(parse(frame));
        // Reject overlong varints, duplicate fields and unknown data before measurement.
        if (!Arrays.equals(frame, build(logical).toByteArray()))
            throw new RejectedInput("noncanonical_protobuf");
        return Contract.canonical(logical);
    }
}
