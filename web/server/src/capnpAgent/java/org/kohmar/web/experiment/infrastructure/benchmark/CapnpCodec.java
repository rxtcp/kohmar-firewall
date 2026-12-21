package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.capnproto.Data;
import org.capnproto.DecodeException;
import org.capnproto.MessageBuilder;
import org.capnproto.ReaderOptions;
import org.capnproto.Serialize;
import org.capnproto.Text;
import org.jspecify.annotations.Nullable;
import org.kohmar.agent.capwire.Messages.Envelope;
import org.kohmar.agent.capwire.Messages.Field;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

public final class CapnpCodec implements Codec {
    private static final int WORD = 8;
    private static final int MAX_FRAME = 262144;
    private static final int MAX_OCTETS = 65536;
    private static final int MAX_FIELDS = 16;
    private static final int WEIGHT_COUNT = 8;
    private static final ReaderOptions LIMITS = new ReaderOptions(MAX_FRAME / WORD, 8);
    private static final Set<String> UNSIGNED = Set.of("alert_id", "expected_version", "packets", "version");
    private static final JsonNodeFactory JSON = JsonNodeFactory.instance;
    private static final byte[] EMPTY = new byte[0];

    private record Entry(Text.Reader key, Object value) {}
    private record Input(int version, Text.Reader corpus, Text.Reader source, Text.Reader stream, long sequence,
                         Text.Reader correlation, int payload, int actual, Text.Reader checksum, List<Entry> fields) {
        int reserveWords() { return (payload + WORD - 1) / WORD + 512; }
    }

    private @Nullable Input input;
    private ByteBuffer scratch = ByteBuffer.allocate(0);
    private byte[] output = EMPTY;

    @Override public String id() { return "K06"; }
    @Override public boolean supportsInspection() { return true; }

    private static int[] weights(JsonNode data) {
        var result = new int[data.size()];
        for (int i = 0; i < result.length; i++) result[i] = data.path(i).asInt();
        return result;
    }

    private static Object fieldValue(String name, JsonNode value) {
        if (UNSIGNED.contains(name)) return Long.parseUnsignedLong(value.asText());
        if (name.equals("hex")) return new Data.Reader(HexFormat.of().parseHex(value.asText()));
        if (value.isArray()) return weights(value);
        if (value.isBoolean()) return value.asBoolean();
        if (value.isTextual()) return new Text.Reader(value.asText());
        return value.asInt();
    }

    private static Text.Reader text(ObjectNode logical, String name) { return new Text.Reader(logical.path(name).asText()); }

    private static Input prepareInput(ObjectNode logical) {
        var fields = new ArrayList<>(((ObjectNode) logical.path("body")).properties());
        fields.sort(Comparator.comparing(Map.Entry::getKey));
        return new Input(logical.path("schema_version").asInt(), text(logical, "corpus"), text(logical, "source_id"),
                text(logical, "stream_id"), Long.parseUnsignedLong(logical.path("sequence").asText()),
                text(logical, "correlation_id"), logical.path("payload_bytes").asInt(), logical.path("actual_bytes").asInt(),
                text(logical, "content_sha256"), fields.stream().map(field -> new Entry(new Text.Reader(field.getKey()),
                        fieldValue(field.getKey(), field.getValue()))).toList());
    }

    @Override public void prepare(ObjectNode value) {
        var prepared = prepareInput(value);
        input = prepared;
        scratch = ByteBuffer.allocate(WORD * prepared.reserveWords());
    }

    private static void writeField(Field.Builder field, Entry entry) {
        field.setName(entry.key());
        switch (entry.value()) {
            case Text.Reader value -> field.setText(value);
            case Long value -> field.setExactUnsigned(value);
            case Integer value -> field.setInteger(value);
            case Boolean value -> field.setFlag(value);
            case Data.Reader value -> field.setOctets(value);
            case int[] value -> {
                var weights = field.initWeights(value.length);
                for (int i = 0; i < value.length; i++) weights.set(i, value[i]);
            }
            default -> throw new RejectedInput("capnp_union");
        }
    }

    private static Frame write(MessageBuilder builder, Input input, byte[] output) {
        var root = builder.initRoot(Envelope.factory);
        root.setSchemaVersion(input.version());
        root.setCorpus(input.corpus());
        root.setSourceId(input.source());
        root.setStreamId(input.stream());
        root.setSequence(input.sequence());
        root.setCorrelationId(input.correlation());
        root.setPayloadBytes(input.payload());
        root.setActualBytes(input.actual());
        root.setContentSha256(input.checksum());
        var body = root.initBody(input.fields().size());
        for (int i = 0; i < input.fields().size(); i++) writeField(body.get(i), input.fields().get(i));
        var segments = builder.getSegmentsForOutput();
        if (segments.length != 1 || segments[0].remaining() > MAX_FRAME - WORD) throw new RejectedInput("capnp_segment");
        int length = WORD + segments[0].remaining();
        if (output.length < length) output = new byte[length];
        // Standard unpacked stream framing for a single segment.
        ByteBuffer.wrap(output).order(ByteOrder.LITTLE_ENDIAN).putInt(0).putInt(segments[0].remaining() / WORD).put(segments[0]);
        return new Frame(output, length);
    }

    @Override public Frame encode(boolean reuse) {
        var prepared = Objects.requireNonNull(input);
        if (!reuse) {
            var fresh = write(new MessageBuilder(prepared.reserveWords()), prepared, EMPTY);
            output = fresh.data();
            return fresh;
        }
        var builder = new MessageBuilder(scratch);
        try {
            var frame = write(builder, prepared, output);
            output = frame.data();
            return frame;
        } finally {
            builder.clearFirstSegment();
        }
    }

    private static Envelope.Reader read(byte[] frame) {
        if (frame.length < 2 * WORD || frame.length > MAX_FRAME || frame.length % WORD != 0)
            throw new RejectedInput("capnp_segment");
        var bytes = ByteBuffer.wrap(frame).order(ByteOrder.LITTLE_ENDIAN);
        if (bytes.getInt(0) != 0 || bytes.getInt(4) != frame.length / WORD - 1)
            throw new RejectedInput("capnp_segment");
        try {
            return Serialize.read(bytes, LIMITS).getRoot(Envelope.factory);
        } catch (IOException | DecodeException malformed) {
            throw new RejectedInput("capnp");
        }
    }

    private static void structural(Envelope.Reader root) {
        if (Integer.toUnsignedLong(root.getPayloadBytes()) > MAX_OCTETS || Integer.toUnsignedLong(root.getActualBytes()) > MAX_OCTETS)
            throw new RejectedInput("capnp_length");
        if (root.getCorpus().size() == 0 || root.getSourceId().size() == 0 || root.getStreamId().size() == 0
                || root.getCorrelationId().size() == 0 || root.getContentSha256().size() != 64 || !root.hasBody())
            throw new RejectedInput("capnp_required");
        var body = root.getBody();
        if (body.size() > MAX_FIELDS) throw new RejectedInput("capnp_length");
        for (var field : body) {
            if (field.getName().size() == 0) throw new RejectedInput("capnp_required");
            boolean bounded = switch (field.which()) {
                case TEXT -> field.hasText() && field.getText().size() <= MAX_OCTETS;
                case OCTETS -> field.hasOctets() && field.getOctets().size() <= MAX_OCTETS;
                case WEIGHTS -> field.getWeights().size() == WEIGHT_COUNT;
                case EXACT_UNSIGNED, INTEGER, FLAG -> true;
                default -> false;
            };
            if (!bounded) throw new RejectedInput("capnp_length");
        }
    }

    @Override public void validate(byte[] frame) { structural(read(frame)); }

    @Override public long readFields(byte[] frame) {
        var root = read(frame);
        return root.getSequence() ^ (long) root.getPayloadBytes() << 32 ^ root.getActualBytes();
    }

    private static JsonNode data(Field.Reader field) {
        return switch (field.which()) {
            case TEXT -> JSON.textNode(field.getText().toString());
            case EXACT_UNSIGNED -> JSON.textNode(Long.toUnsignedString(field.getExactUnsigned()));
            case INTEGER -> JSON.numberNode(field.getInteger());
            case FLAG -> JSON.booleanNode(field.getFlag());
            case OCTETS -> JSON.textNode(HexFormat.of().formatHex(field.getOctets().toArray()));
            case WEIGHTS -> {
                var numbers = field.getWeights();
                var result = JSON.arrayNode();
                for (int i = 0; i < numbers.size(); i++) result.add(numbers.get(i));
                yield result;
            }
            default -> throw new RejectedInput("capnp_union");
        };
    }

    private static ObjectNode extract(Envelope.Reader root) {
        var result = JSON.objectNode().put("schema_version", Integer.toUnsignedLong(root.getSchemaVersion()))
                .put("corpus", root.getCorpus().toString()).put("source_id", root.getSourceId().toString())
                .put("stream_id", root.getStreamId().toString()).put("sequence", Long.toUnsignedString(root.getSequence()))
                .put("correlation_id", root.getCorrelationId().toString()).put("payload_bytes", root.getPayloadBytes())
                .put("actual_bytes", root.getActualBytes()).put("content_sha256", root.getContentSha256().toString());
        var body = result.putObject("body");
        for (var field : root.getBody()) {
            String key = field.getName().toString();
            if (body.has(key)) throw new RejectedInput("duplicate");
            body.set(key, data(field));
        }
        return result;
    }

    @Override public int materialize(byte[] frame) { return extract(read(frame)).path("content_sha256").asText().charAt(0); }

    @Override public byte[] logical(byte[] frame) {
        try {
            var root = read(frame);
            structural(root);
            var logical = extract(root);
            var prepared = prepareInput(logical);
            var normalized = write(new MessageBuilder(prepared.reserveWords()), prepared, EMPTY);
            if (!Arrays.equals(frame, normalized.copy())) throw new RejectedInput("noncanonical_capnp");
            return Contract.canonical(logical);
        } catch (DecodeException | IndexOutOfBoundsException malformed) {
            throw new RejectedInput("capnp");
        }
    }
}
