package org.kohmar.web.experiment.infrastructure.benchmark;

import com.google.protobuf.InvalidProtocolBufferException;
import java.util.Arrays;
import org.kohmar.agent.proto.TransportFrames.Receipt;
import org.kohmar.agent.proto.TransportFrames.Reply;
import org.kohmar.agent.proto.TransportFrames.Request;
import org.kohmar.agent.proto.TransportFrames.Result;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

public final class ProtoPollWire implements PollWire {
    private static final JsonNodeFactory JSON = JsonNodeFactory.instance;

    private final String id;

    public ProtoPollWire() { this("T02"); }
    private ProtoPollWire(String id) { this.id = id; }

    @Override public PollWire forAdapter(String adapter) {
        if (!adapter.equals("T02") && !adapter.equals("T04") && !adapter.equals("T05") && !adapter.equals("T06") && !adapter.equals("T07")) throw new IllegalArgumentException("adapter");
        return new ProtoPollWire(adapter);
    }

    @Override public String adapter() { return id; }
    @Override public String route() { return id.equals("T05") ? "/kohmar.transport.v1.Exchange/Transfer" : id.equals("T04") ? "/benchmark/v1/stream" : "/benchmark/v1/protobuf"; }
    @Override public String media() { return id.equals("T05") ? "application/grpc+proto" : "application/x-protobuf"; }
    @Override public int size(ObjectNode message) { return ProtoCodec.build(message).getSerializedSize(); }

    private static void require(boolean valid) {
        if (!valid) throw new IllegalArgumentException("protobuf_request");
    }

    private static ObjectNode result(Result result) {
        var receipt = result.getReceipt();
        require(result.hasCommandId() && result.hasStatus() && receipt.hasCorrelationId()
                && receipt.hasContentSha256() && receipt.hasSendIndex() && result.getUnknownFields().asMap().isEmpty()
                && receipt.getUnknownFields().asMap().isEmpty());
        return JSON.objectNode().put("command_id", result.getCommandId()).put("status", result.getStatus())
                .put("correlation_id", receipt.getCorrelationId()).put("content_sha256", receipt.getContentSha256())
                .put("send_index", receipt.getSendIndex());
    }

    @Override public ObjectNode decode(byte[] input) {
        Request request;
        try {
            request = Request.parseFrom(input);
        } catch (InvalidProtocolBufferException invalid) {
            throw new IllegalArgumentException("protobuf_request", invalid);
        }
        require(request.hasVersion() && request.hasDeviceId() && request.hasBootId() && request.hasSnapshotSequence()
                && request.hasObservedAt() && request.hasDroppedEvents() && request.hasCommandJournalAvailable()
                && request.hasBatch() && request.getBatch().getEventsCount() <= 64 && request.getResultsCount() <= 1
                && request.getUnknownFields().asMap().isEmpty() && request.getBatch().getUnknownFields().asMap().isEmpty()
                && Arrays.equals(input, request.toByteArray()));
        var frame = JSON.objectNode().put("version", request.getVersion()).put("device_id", request.getDeviceId())
                .put("boot_id", request.getBootId()).put("observed_at", request.getObservedAt())
                .put("snapshot_sequence", Long.toUnsignedString(request.getSnapshotSequence()));
        frame.putObject("snapshot").put("dropped_events", Long.toUnsignedString(request.getDroppedEvents()))
                .put("command_journal_available", request.getCommandJournalAvailable());
        var capabilities = frame.putArray("capabilities");
        request.getCapabilitiesList().forEach(capabilities::add);
        var events = frame.putArray("events");
        for (var event : request.getBatch().getEventsList()) {
            require(event.hasSequence() && event.hasSendIndex() && event.hasPhase() && event.hasObservedAt()
                    && event.hasType() && event.hasBenchmark() && event.getUnknownFields().asMap().isEmpty());
            var logical = ProtoCodec.extract(event.getBenchmark());
            require(ProtoCodec.build(logical).equals(event.getBenchmark()));
            events.addObject().put("sequence", Long.toUnsignedString(event.getSequence()))
                    .put("send_index", event.getSendIndex()).put("phase", event.getPhase())
                    .put("observed_at", event.getObservedAt()).put("type", event.getType()).set("benchmark", logical);
        }
        var results = frame.putArray("results");
        for (var row : request.getResultsList()) results.add(result(row));
        return frame;
    }

    private static Receipt receipt(JsonNode row) {
        return Receipt.newBuilder().setCorrelationId(row.path("correlation_id").asText())
                .setContentSha256(row.path("content_sha256").asText()).setSendIndex(row.path("send_index").asInt()).build();
    }

    @Override public byte[] encode(ObjectNode reply) {
        var out = Reply.newBuilder().setVersion(reply.path("version").asInt()).setBootId(reply.path("boot_id").asText())
                .setAckSequence(Long.parseUnsignedLong(reply.path("ack_sequence").asText()));
        for (var row : reply.path("receipts")) out.addReceipts(receipt(row));
        for (var row : reply.path("commands"))
            out.addCommandsBuilder().setCommandId(row.path("command_id").asText()).setDeviceId(row.path("device_id").asText())
                    .setType(row.path("type").asText()).setSendIndex(row.path("send_index").asInt())
                    .setBenchmark(ProtoCodec.build((ObjectNode) row.path("benchmark")));
        for (var row : reply.path("result_ack"))
            out.addResultAckBuilder().setCommandId(row.path("command_id").asText())
                    .setStatus(row.path("status").asText()).setReceipt(receipt(row));
        return out.build().toByteArray();
    }
}
