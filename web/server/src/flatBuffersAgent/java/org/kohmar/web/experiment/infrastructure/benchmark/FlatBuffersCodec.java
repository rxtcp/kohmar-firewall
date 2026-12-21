package org.kohmar.web.experiment.infrastructure.benchmark;

import com.google.flatbuffers.FlatBufferBuilder;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import org.jspecify.annotations.Nullable;
import org.kohmar.agent.flat.Corpus;
import org.kohmar.agent.flat.Envelope;
import org.kohmar.agent.flat.Field;
import org.kohmar.agent.flat.Value;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

public final class FlatBuffersCodec implements Codec {
    private static final JsonNodeFactory JSON = JsonNodeFactory.instance;
    private record ValueInput(int field, long scalar, @Nullable String text, byte @Nullable [] bytes,
                              int @Nullable [] weights) {}
    private record Input(long version, int corpus, String source, String stream, long sequence, String correlation,
                         long payload, long actual, String checksum, List<ValueInput> fields) {}
    private enum Kind { U64, I32, U32, BOOL, TEXT, BYTES, WEIGHTS }

    private @Nullable Input input;
    private FlatBufferBuilder builder = new FlatBufferBuilder();

    @Override public String id() { return "K05"; }
    @Override public boolean supportsInspection() { return true; }

    private static Kind kind(int field) {
        return switch (field) {
            case Field.alert_id, Field.expected_version, Field.packets, Field.version -> Kind.U64;
            case Field.rule_id -> Kind.I32;
            case Field.column, Field.cpu_milli_pct, Field.priority, Field.row, Field.score_milli -> Kind.U32;
            case Field.capture_active, Field.enabled -> Kind.BOOL;
            case Field.hex -> Kind.BYTES;
            case Field.weights_milli -> Kind.WEIGHTS;
            case Field.command_id, Field.detector, Field.label, Field.pad,
                    Field.policy_action, Field.status, Field.type -> Kind.TEXT;
            default -> throw new RejectedInput("flatbuffers_field");
        };
    }

    private static int number(String key, String[] names) {
        for (int i = 1; i < names.length; i++) {
            if (names[i].equals(key)) return i;
        }
        throw new RejectedInput("flatbuffers_field");
    }

    private static int[] weights(JsonNode data) {
        var result = new int[data.size()];
        for (int i = 0; i < result.length; i++) result[i] = data.path(i).asInt();
        return result;
    }

    private static ValueInput field(Map.Entry<String, JsonNode> entry) {
        var data = entry.getValue();
        int id = number(entry.getKey(), Field.names);
        return switch (kind(id)) {
            case U64 -> new ValueInput(id, Long.parseUnsignedLong(data.asText()), null, null, null);
            case I32, U32 -> new ValueInput(id, data.asLong(), null, null, null);
            case BOOL -> new ValueInput(id, data.asBoolean() ? 1 : 0, null, null, null);
            case TEXT -> new ValueInput(id, 0, data.asText(), null, null);
            case BYTES -> new ValueInput(id, 0, null, HexFormat.of().parseHex(data.asText()), null);
            case WEIGHTS -> new ValueInput(id, 0, null, null, weights(data));
        };
    }

    private static Input prepareInput(ObjectNode data) {
        var body = (ObjectNode) data.path("body");
        var fields = new ArrayList<>(body.properties());
        fields.sort(Comparator.comparing(Map.Entry::getKey));
        return new Input(data.path("schema_version").asLong(), number(data.path("corpus").asText(), Corpus.names),
                data.path("source_id").asText(), data.path("stream_id").asText(),
                Long.parseUnsignedLong(data.path("sequence").asText()), data.path("correlation_id").asText(),
                data.path("payload_bytes").asLong(), data.path("actual_bytes").asLong(),
                data.path("content_sha256").asText(), fields.stream().map(FlatBuffersCodec::field).toList());
    }

    @Override public void prepare(ObjectNode value) { input = prepareInput(value); }

    private static Frame write(FlatBufferBuilder output, Input value) {
        int source = output.createString(value.source());
        int stream = output.createString(value.stream());
        int correlation = output.createString(value.correlation());
        int checksum = output.createString(value.checksum());
        var fields = new int[value.fields().size()];
        for (int i = 0; i < fields.length; i++) {
            var field = value.fields().get(i);
            int text = field.text() == null ? 0 : output.createString(field.text());
            int bytes = field.bytes() == null ? 0 : Value.createOctetsVector(output, field.bytes());
            int weights = field.weights() == null ? 0 : Value.createWeightsVector(output, field.weights());
            Value.startValue(output);
            Value.addScalar(output, field.scalar());
            Value.addWeights(output, weights);
            Value.addOctets(output, bytes);
            Value.addText(output, text);
            Value.addField(output, field.field());
            fields[i] = Value.endValue(output);
        }
        int body = Envelope.createBodyVector(output, fields);
        // Generated Java adders suppress zero even for optional scalars in the schema.
        output.forceDefaults(true);
        Envelope.startEnvelope(output);
        Envelope.addSequence(output, value.sequence());
        Envelope.addBody(output, body);
        Envelope.addContentSha256(output, checksum);
        Envelope.addActualBytes(output, value.actual());
        Envelope.addPayloadBytes(output, value.payload());
        Envelope.addCorrelationId(output, correlation);
        Envelope.addStreamId(output, stream);
        Envelope.addSourceId(output, source);
        Envelope.addSchemaVersion(output, value.version());
        Envelope.addCorpus(output, value.corpus());
        int envelope = Envelope.endEnvelope(output);
        output.forceDefaults(false);
        Envelope.finishEnvelopeBuffer(output, envelope);
        var bytes = output.dataBuffer();
        return new Frame(bytes.array(), bytes.arrayOffset() + bytes.position(), bytes.remaining());
    }

    @Override public Frame encode(boolean reuse) {
        if (reuse) builder.clear();
        else builder = new FlatBufferBuilder();
        return write(builder, Objects.requireNonNull(input));
    }

    @Override public void validate(byte[] frame) { FlatBuffersStructure.validate(frame); }

    private static Envelope view(byte[] frame) { return Envelope.getRootAsEnvelope(ByteBuffer.wrap(frame)); }

    @Override public long readFields(byte[] frame) {
        var data = view(frame);
        return data.sequence() ^ data.payloadBytes() << 32 ^ data.actualBytes();
    }

    private static JsonNode value(Value entry) {
        long scalar = entry.scalar();
        return switch (kind(entry.field())) {
            case U64 -> JSON.textNode(Long.toUnsignedString(scalar));
            case I32 -> JSON.numberNode(scalar);
            case U32 -> {
                if (scalar < 0 || scalar > 0xffff_ffffL) throw new RejectedInput("flatbuffers_integer");
                yield JSON.numberNode(scalar);
            }
            case BOOL -> {
                if (scalar != 0 && scalar != 1) throw new RejectedInput("flatbuffers_bool");
                yield JSON.booleanNode(scalar == 1);
            }
            case TEXT -> {
                var text = entry.text();
                if (text == null) throw new RejectedInput("flatbuffers_required");
                yield JSON.textNode(text);
            }
            case BYTES -> {
                var octets = entry.octetsAsByteBuffer();
                if (octets == null) throw new RejectedInput("flatbuffers_required");
                var bytes = new byte[octets.remaining()];
                octets.get(bytes);
                yield JSON.textNode(HexFormat.of().formatHex(bytes));
            }
            case WEIGHTS -> {
                if (entry.weightsLength() != 8) throw new RejectedInput("flatbuffers_length");
                var result = JSON.arrayNode();
                for (int i = 0; i < 8; i++) result.add(entry.weights(i));
                yield result;
            }
        };
    }

    private static ObjectNode extract(byte[] frame) {
        var data = view(frame);
        if (data.corpus() < Corpus.empty || data.corpus() > Corpus.som) throw new RejectedInput("flatbuffers_corpus");
        var logical = JSON.objectNode().put("schema_version", data.schemaVersion()).put("corpus", Corpus.name(data.corpus()))
                .put("source_id", data.sourceId()).put("stream_id", data.streamId())
                .put("sequence", Long.toUnsignedString(data.sequence())).put("correlation_id", data.correlationId())
                .put("payload_bytes", data.payloadBytes()).put("actual_bytes", data.actualBytes())
                .put("content_sha256", data.contentSha256());
        var body = logical.putObject("body");
        for (int i = 0; i < data.bodyLength(); i++) {
            var entry = data.body(i);
            var item = value(entry);
            String key = Field.name(entry.field());
            if (body.has(key)) throw new RejectedInput("duplicate");
            body.set(key, item);
        }
        return logical;
    }

    @Override public int materialize(byte[] frame) {
        var checksum = extract(frame).path("content_sha256").asText();
        if (checksum.length() != 64) throw new RejectedInput("checksum");
        return checksum.charAt(0);
    }

    @Override public byte[] logical(byte[] frame) {
        validate(frame);
        var logical = extract(frame);
        if (!Arrays.equals(frame, write(new FlatBufferBuilder(), prepareInput(logical)).copy()))
            throw new RejectedInput("noncanonical_flatbuffers");
        return Contract.canonical(logical);
    }
}
