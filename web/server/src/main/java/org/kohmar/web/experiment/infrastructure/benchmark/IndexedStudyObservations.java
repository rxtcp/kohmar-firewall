package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.function.BiConsumer;
import org.jspecify.annotations.Nullable;
import org.kohmar.web.experiment.application.StudyObservations;
import org.kohmar.web.experiment.application.StudyViews;
import org.kohmar.web.experiment.domain.JobKey;
import org.kohmar.web.experiment.domain.Study.Artifact;
import org.kohmar.web.experiment.domain.Study.AttemptId;
import org.kohmar.web.experiment.domain.Study.Rejected;
import org.kohmar.web.experiment.domain.Study.RunId;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

@Component
class IndexedStudyObservations implements StudyObservations {
    private static final long MAX_BLOCK_BYTES = 2L << 20;
    private static final long MAX_INDEX_BYTES = 8L << 20;
    private static final int MAX_BLOCKS = 100000;
    private record Journal(String index, String prefix, String folder) {}
    private record Block(String name, long first, int rows, long bytes, String hash) {}
    private record Source(JsonNode attempt, List<Block> blocks, long total) {}
    private record Point(long offset, @Nullable Long time, @Nullable Long value, String artifact, int row) {}

    private static final class Bucket {
        @Nullable Point minimum;
        @Nullable Point maximum;
        @Nullable Point gap;

        void observe(Point point) {
            var value = point.value();
            if (value == null || point.time() == null) {
                if (gap == null) gap = point;
                return;
            }
            var low = minimum;
            var high = maximum;
            if (low == null || value < Objects.requireNonNull(low.value())) minimum = point;
            if (high == null || value > Objects.requireNonNull(high.value())) maximum = point;
        }

        List<Point> points() {
            var values = new ArrayList<Point>(3);
            if (minimum != null) values.add(minimum);
            if (maximum != null && !maximum.equals(minimum)) values.add(maximum);
            if (gap != null) values.add(gap);
            values.sort(Comparator.comparingLong(Point::offset));
            return values;
        }
    }

    private final StudyViews views;
    private final PublishedStudyEvidence evidence;
    private final ObjectMapper json;

    IndexedStudyObservations(StudyViews views, PublishedStudyEvidence evidence, ObjectMapper json) {
        this.views = views;
        this.evidence = evidence;
        this.json = json;
    }

    @Override
    @Transactional(readOnly = true)
    public String page(JobKey key, RunId runId, AttemptId attemptId, Kind kind, long offset, int limit) {
        if (offset < 0 || offset > Integer.MAX_VALUE || limit < 1 || limit > 100) throw new Rejected("invalid", "page");
        var source = source(key, runId, attemptId, kind);
        var reply = identity(key, runId, attemptId, kind, source).put("offset", offset);
        var output = reply.putArray("rows");
        for (var block : source.blocks()) {
            if (block.first() + block.rows() <= offset || block.first() >= offset + limit) continue;
            var artifact = artifact(source, block);
            visit(artifact, block.rows(), (int) Math.max(0, offset - block.first()),
                    (int) Math.min(block.rows(), offset + limit - block.first()), (row, value) ->
                            output.addObject().put("artifact_id", artifact.id().value().toString()).put("row", row).set("value", value));
        }
        if (offset + output.size() < source.total()) reply.put("next", offset + output.size());
        else reply.putNull("next");
        return reply.toString();
    }

    @Override
    @Transactional(readOnly = true)
    public String series(JobKey key, RunId runId, AttemptId attemptId, Kind kind, String metric, int bins) {
        if (bins < 1 || bins > 150) throw new Rejected("invalid", "bins");
        var allowed = switch (kind) {
            case SENDER -> Set.of("rtt", "framed", "lag");
            case RECEIVER -> Set.of("processing");
            case RESOURCES -> Set.of("queue", "cpu_cpp", "cpu_java", "rss_cpp", "rss_java", "gc", "disk");
        };
        if (!allowed.contains(metric)) throw new Rejected("invalid", "metric");
        var source = source(key, runId, attemptId, kind);
        var answer = identity(key, runId, attemptId, kind, source).put("metric", metric);
        var buckets = new Bucket[bins];
        for (int i = 0; i < bins; i++) buckets[i] = new Bucket();
        for (var block : source.blocks()) {
            var artifact = artifact(source, block);
            visit(artifact, block.rows(), 0, block.rows(), (row, value) -> {
                if (value.path("phase").asText().equals("warmup")) return;
                long ordinal = block.first() + row;
                int bucket = (int) (ordinal * bins / source.total());
                String clock = switch (kind) {
                    case SENDER -> "scheduled_ns";
                    case RECEIVER -> "received_ns";
                    case RESOURCES -> "elapsed_ns";
                };
                buckets[bucket].observe(new Point(ordinal, number(value.path(clock)), measure(value, metric),
                        artifact.id().value().toString(), row));
            });
        }
        var values = answer.putArray("points");
        for (var bucket : buckets) {
            for (var point : bucket.points()) {
                var item = values.addObject().put("offset", point.offset()).put("artifact_id", point.artifact()).put("row", point.row()).put("gap_in_bucket", bucket.gap != null);
                if (point.time() == null) item.putNull("time");
                else item.put("time", point.time().toString());
                if (point.value() == null) item.putNull("value");
                else item.put("value", point.value().toString());
            }
        }
        return answer.toString();
    }

    private ObjectNode identity(JobKey key, RunId run, AttemptId attempt, Kind kind, Source source) {
        var reply = json.createObjectNode().put("study_id", key.id().value().toString()).put("run_id", run.value().toString())
                .put("attempt_id", attempt.value().toString()).put("kind", kind.value()).put("total", source.total());
        reply.set("validity", source.attempt().path("validity"));
        return reply;
    }

    private Source source(JobKey key, RunId runId, AttemptId attemptId, Kind kind) {
        var run = json.readTree(views.run(key, runId));
        var attempt = run.path("attempts").valueStream().filter(row -> row.path("id").asText().equals(attemptId.value().toString()))
                .findFirst().orElseThrow(Rejected::missing);
        var journal = journal(kind, run.path("parameters"));
        var index = evidence.document(attempt, journal.index(), MAX_INDEX_BYTES);
        var blocks = index.path("blocks");
        if (!blocks.isArray() || blocks.size() > MAX_BLOCKS) throw new Rejected("integrity", "index");
        var records = new ArrayList<Block>();
        long total = 0;
        int position = 0;
        for (var block : blocks) {
            String name = journal.prefix() + position++ + ".jsonl";
            int rows = block.path("rows").asInt(-1);
            if (!name.equals(block.path("name").asText()) || rows < 1 || rows > 65536)
                throw new Rejected("integrity", "index");
            records.add(new Block(journal.folder() + name, total, rows, block.path("bytes").asLong(-1), block.path("sha256").asText()));
            total += rows;
        }
        if (kind == Kind.RESOURCES && total != index.path("rows").asLong(-1)) throw new Rejected("integrity", "index");
        return new Source(attempt, List.copyOf(records), total);
    }

    private Artifact artifact(Source source, Block block) {
        var artifact = evidence.artifact(source.attempt(), block.name());
        if (artifact.size() != block.bytes() || !artifact.sha256().equals(block.hash())) throw new Rejected("integrity", "index");
        return artifact;
    }

    private static Journal journal(Kind kind, JsonNode parameters) {
        if (kind == Kind.RESOURCES) return new Journal("resource-index.json", "resource-", "");
        boolean local = parameters.path("placement").asText().equals("in_process");
        if (local && kind == Kind.RECEIVER) throw Rejected.missing();
        boolean reverse = parameters.path("workload").path("direction").asText().equals("java_to_cpp");
        String role = local || reverse == (kind == Kind.SENDER) ? "java/" : "cpp/";
        return new Journal(role + "index.json", "block-", role);
    }

    private void visit(Artifact artifact, int expectedRows, int from, int to, BiConsumer<Integer, JsonNode> visitor) {
        var raw = evidence.verified(artifact, MAX_BLOCK_BYTES);
        try (var reader = new BufferedReader(new InputStreamReader(new ByteArrayInputStream(raw), StandardCharsets.UTF_8))) {
            int row = 0;
            for (String line; (line = reader.readLine()) != null; row++) {
                if (row < from || row >= to) continue;
                var value = json.readTree(line);
                if (!value.isObject()) throw new Rejected("integrity", "observation");
                visitor.accept(row, value);
            }
            if (row != expectedRows) throw new Rejected("integrity", "index");
        } catch (IOException | JacksonException invalid) {
            throw new Rejected("integrity", "observation");
        }
    }

    private static @Nullable Long measure(JsonNode value, String metric) {
        var nodes = value.path("participants");
        return switch (metric) {
            case "rtt" -> difference(value, "ack_received_ns", "submitted_ns");
            case "lag" -> difference(value, "submitted_ns", "scheduled_ns");
            case "processing" -> difference(value, "handled_ns", "received_ns");
            case "framed" -> number(value.path("framed_bytes"));
            case "cpu_cpp" -> number(nodes.path("cpp").path("cpu_ns"));
            case "cpu_java" -> number(nodes.path("java").path("cpu_ns"));
            case "rss_cpp" -> number(nodes.path("cpp").path("rss"));
            case "rss_java" -> number(nodes.path("java").path("rss"));
            case "gc" -> number(value.path("gc_ns"));
            case "disk" -> number(value.path("disk_bytes"));
            case "queue" -> number(value.path("queue"));
            default -> throw new Rejected("invalid", "metric");
        };
    }

    private static @Nullable Long number(JsonNode node) {
        String value = node.asText();
        return value.matches("[0-9]{1,18}") ? Long.parseLong(value) : null;
    }

    private static @Nullable Long difference(JsonNode object, String end, String start) {
        var a = number(object.path(start));
        var b = number(object.path(end));
        return a == null || b == null || a > b ? null : b - a;
    }
}
