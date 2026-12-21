package org.kohmar.web.device.adapter.web;

import com.google.protobuf.InvalidProtocolBufferException;
import java.io.IOException;
import java.io.InputStream;
import org.kohmar.web.device.adapter.web.wire.DeviceExchangeV1.ExchangeArray;
import org.kohmar.web.device.adapter.web.wire.DeviceExchangeV1.ExchangeDocument;
import org.kohmar.web.device.adapter.web.wire.DeviceExchangeV1.ExchangeNull;
import org.kohmar.web.device.adapter.web.wire.DeviceExchangeV1.ExchangeObject;
import org.kohmar.web.device.adapter.web.wire.DeviceExchangeV1.ExchangeValue;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

@Component
final class ProtobufDeviceExchange implements DeviceProtobuf {
    private static final JsonNodeFactory NODES = JsonNodeFactory.instance;
    private static final int MAX_DEPTH = 32;

    @Override public ObjectNode read(InputStream input) throws IOException {
        byte[] bytes = input.readNBytes(DeviceProtocol.MAX_BYTES + 1);
        if (bytes.length > DeviceProtocol.MAX_BYTES) throw tooLarge();
        try {
            var document = ExchangeDocument.parseFrom(bytes);
            if (!document.hasFrame()) throw invalid();
            return object(document.getFrame(), 0);
        } catch (InvalidProtocolBufferException invalid) {
            throw invalid();
        }
    }

    @Override public byte[] encode(ObjectNode frame) {
        var document = ExchangeDocument.newBuilder().setFrame(object(frame, 0)).build();
        if (document.getSerializedSize() > DeviceProtocol.MAX_BYTES) throw tooLarge();
        return document.toByteArray();
    }

    private static ObjectNode object(ExchangeObject source, int depth) {
        var target = NODES.objectNode();
        for (var field : source.getFieldsList()) {
            if (target.has(field.getKey()) || !field.hasValue()) throw invalid();
            target.set(field.getKey(), value(field.getValue(), depth + 1));
        }
        return target;
    }

    private static ExchangeObject object(JsonNode source, int depth) {
        var target = ExchangeObject.newBuilder();
        for (var item : source.properties())
            target.addFieldsBuilder().setKey(item.getKey()).setValue(value(item.getValue(), depth + 1));
        return target.build();
    }

    private static JsonNode value(ExchangeValue source, int depth) {
        if (depth > MAX_DEPTH) throw invalid();
        return switch (source.getKindCase()) {
            case BOOLEAN -> NODES.booleanNode(source.getBoolean());
            case INTEGER -> NODES.numberNode(source.getInteger());
            case DECIMAL -> {
                if (!Double.isFinite(source.getDecimal())) throw invalid();
                yield NODES.numberNode(source.getDecimal());
            }
            case TEXT -> NODES.stringNode(source.getText());
            case OBJECT -> object(source.getObject(), depth);
            case ARRAY -> {
                var target = NODES.arrayNode();
                for (var item : source.getArray().getItemsList()) target.add(value(item, depth + 1));
                yield target;
            }
            case NIL -> {
                if (source.getNil() != ExchangeNull.EXCHANGE_NULL) throw invalid();
                yield NODES.nullNode();
            }
            case KIND_NOT_SET -> throw invalid();
        };
    }

    private static ExchangeValue value(JsonNode source, int depth) {
        if (depth > MAX_DEPTH) throw invalid();
        var target = ExchangeValue.newBuilder();
        switch (source.getNodeType()) {
            case BOOLEAN -> target.setBoolean(source.asBoolean());
            case NUMBER -> {
                if (source.isIntegralNumber()) {
                    if (!source.canConvertToLong()) throw invalid();
                    target.setInteger(source.asLong());
                } else {
                    if (!Double.isFinite(source.asDouble())) throw invalid();
                    target.setDecimal(source.asDouble());
                }
            }
            case STRING -> target.setText(source.asText());
            case OBJECT -> target.setObject(object(source, depth));
            case ARRAY -> {
                var array = ExchangeArray.newBuilder();
                for (var item : source) array.addItems(value(item, depth + 1));
                target.setArray(array);
            }
            case NULL -> target.setNil(ExchangeNull.EXCHANGE_NULL);
            default -> throw invalid();
        }
        return target.build();
    }

    private static ResponseStatusException invalid() {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid Protobuf device object");
    }

    private static ResponseStatusException tooLarge() {
        return new ResponseStatusException(HttpStatus.PAYLOAD_TOO_LARGE, "Protocol body exceeds 1 MiB");
    }
}
