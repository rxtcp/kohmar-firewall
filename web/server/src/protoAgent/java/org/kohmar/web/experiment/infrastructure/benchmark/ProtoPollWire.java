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
        if (!java.util.Set.of("T02", "T04", "T05", "T06", "T07", "T10", "T13", "T16", "T17", "T18", "T19", "T20", "T21", "T22").contains(adapter))
            throw new IllegalArgumentException("adapter");
        return new ProtoPollWire(adapter);
    }

    @Override public String adapter() { return id; }
    private boolean grpc() { return id.equals("T05") || id.equals("T13") || id.equals("T17"); }
    @Override public String route() { return id.equals("T17") ? "/kohmar.transport.v1.ExchangeUnary/Transfer"
            : grpc() ? "/kohmar.transport.v1.Exchange/Transfer" : id.equals("T04") ? "/benchmark/v1/stream" : "/benchmark/v1/protobuf"; }
    @Override public String media() { return grpc() ? "application/grpc+proto" : "application/x-protobuf"; }
    @Override public int size(ObjectNode message) { return ProtoCodec.build(message).getSerializedSize(); }

    private static void require(boolean valid) {
        if (!valid) throw new IllegalArgumentException("protobuf_request");
    }

    private static ObjectNode result(Result result) {
        var receipt = result.getReceipt();
        require(result.hasCommandId() && result.hasStatus() && receipt.hasCorrelationId()
                && receipt.hasContentSha256() && receipt.hasSendIndex() && result.getUnknownFields().asMap().isEmpty()
                && receipt.getUnknownFields().asMap().isEmpty());
        var row = JSON.objectNode().put("command_id", result.getCommandId()).put("status", result.getStatus())
                .put("correlation_id", receipt.getCorrelationId()).put("content_sha256", receipt.getContentSha256())
                .put("send_index", receipt.getSendIndex());
        if (result.hasStateVersion()) {
            row.put("state_version", Long.toUnsignedString(result.getStateVersion()));
            var rules = row.putArray("rules");
            result.getRulesList().forEach(rule -> {
                require(rule.hasRuleId() && rule.hasPriority() && rule.hasEnabled() && !rule.hasVersion() && !rule.hasPad()
                        && rule.getUnknownFields().asMap().isEmpty());
                rules.addObject().put("rule_id", rule.getRuleId()).put("priority", rule.getPriority()).put("enabled", rule.getEnabled());
            });
            var cells = row.putArray("cells");
            result.getCellsList().forEach(cell -> {
                require(cell.hasRow() && cell.hasColumn() && cell.getWeightsMilliCount() == 8 && !cell.hasPad()
                        && cell.getUnknownFields().asMap().isEmpty());
                var weights = cells.addObject().put("row", cell.getRow()).put("column", cell.getColumn()).putArray("weights_milli");
                cell.getWeightsMilliList().forEach(weights::add);
            });
        } else require(result.getRulesCount() == 0 && result.getCellsCount() == 0);
        return row;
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
        for (var row : reply.path("result_ack")) {
            var result = out.addResultAckBuilder().setCommandId(row.path("command_id").asText())
                    .setStatus(row.path("status").asText()).setReceipt(receipt(row));
            if (row.has("state_version")) {
                result.setStateVersion(Long.parseUnsignedLong(row.path("state_version").asText()));
                for (var rule : row.path("rules"))
                    result.addRulesBuilder().setRuleId(rule.path("rule_id").asInt()).setPriority(rule.path("priority").asInt())
                            .setEnabled(rule.path("enabled").asBoolean());
                for (var cell : row.path("cells")) {
                    var target = result.addCellsBuilder().setRow(cell.path("row").asInt()).setColumn(cell.path("column").asInt());
                    cell.path("weights_milli").forEach(weight -> target.addWeightsMilli(weight.asInt()));
                }
            }
        }
        return out.build().toByteArray();
    }
}
