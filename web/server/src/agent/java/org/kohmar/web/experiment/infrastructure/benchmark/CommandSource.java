package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.concurrent.TimeUnit;
import org.jspecify.annotations.Nullable;
import org.kohmar.web.experiment.infrastructure.filesystem.ObservationLog;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

/** One command in flight. A completed result can be acknowledged again without applying another effect. */
final class CommandSource {
    private static final ObjectMapper JSON = new ObjectMapper();
    private final PollWire wire;
    private final Inputs.Sample sample;
    private final ObservationLog observations;
    private final ObjectNode identity;
    private final ArrayDeque<ObjectNode> queue = new ArrayDeque<>();
    private final long warmup;
    private final String fault;
    private final @Nullable ScenarioPolicy policy;
    private final Thread producer;
    private long origin;
    private long maxWait;
    private int dropped;
    private int peak;
    private int issued;
    private int completed;
    private int acknowledged;
    private int emitted;
    private boolean stopping;
    private @Nullable ObjectNode lastResult;

    CommandSource(Inputs.Sample sample, ObservationLog observations, JsonNode manifest, JsonNode run, PollWire wire, int generation) {
        this.wire = wire;
        this.sample = sample;
        this.observations = observations;
        var timing = manifest.path("request").path("timing");
        fault = manifest.path("request").path("fault_profile").asText("none");
        policy = sample.scenario().equals("S05") ? new ScenarioPolicy() : null;
        warmup = TimeUnit.SECONDS.toNanos(timing.path("warmup_s").asLong());
        long deadline = TimeUnit.SECONDS.toNanos(timing.path("measure_s").asLong() + timing.path("drain_s").asLong());
        identity = JSON.createObjectNode().put("schema_version", 1).put("study_id", manifest.path("study_id").asText())
                .put("variant_id", run.path("variant_id").asText()).put("run_id", run.path("run_id").asText())
                .put("attempt_id", run.path("attempt_id").asText()).put("node_id", "java").put("role", "sender")
                .put("phase", "measure").put("source_id", "1").put("stream_id", "main")
                .put("operation", "command").put("direction", "java_to_cpp").put("clock_id", "java-1-nano")
                .put("payload_bytes", sample.size()).put("deadline_ns", Long.toString(deadline))
                .put("send_index", 0).put("ack_level", "none").put("content_verified", false)
                .put("duplicate", false).put("out_of_order", false);
        if (generation != 0) identity.put("generation", generation);
        producer = Thread.ofPlatform().daemon().name("command-source").unstarted(this::produce);
    }

    void start() {
        origin = System.nanoTime() + warmup;
        producer.start();
    }

    private void produce() {
        try {
            for (int i = 0; i < sample.count(); i++) {
                long due = sample.scheduledNs(i);
                TimeUnit.NANOSECONDS.sleep(origin + due - System.nanoTime());
                var row = identity.deepCopy().put("sequence", Integer.toString(i + 1)).put("correlation_id", "1-" + (i + 1))
                        .put("scheduled_ns", Long.toString(due));
                enqueue(row);
            }
        } catch (InterruptedException stopped) {
            Thread.currentThread().interrupt();
        }
    }

    private synchronized void enqueue(ObjectNode row) {
        if (queue.size() == 512) {
            dropped++;
            publish(row.put("outcome", "rejected").put("reason_code", "overflow"));
        } else {
            queue.add(row.put("submitted_ns", Long.toString(System.nanoTime() - origin)));
            peak = Math.max(peak, queue.size());
            notifyAll();
        }
    }

    private void publish(ObjectNode row) {
        observations.offer(JSON.writeValueAsBytes(row));
    }

    private void accept(JsonNode result) throws IOException {
        if (result.equals(lastResult)) return;
        if (issued == 0) throw new IOException("unexpected_result");
        var row = queue.getFirst();
        var input = sample.at(row.path("sequence").asInt() - 1);
        String key = input.path("correlation_id").asText();
        boolean rejected = fault.equals("command_reject") && row.path("sequence").asInt() == 1;
        var expected = JSON.createObjectNode().put("command_id", key).put("correlation_id", key)
                .put("status", rejected ? "rejected" : "applied").put("content_sha256", input.path("content_sha256").asText())
                .put("send_index", issued - 1);
        if (policy != null) expected.setAll(policy.execute(input.path("body"), sample));
        if (!expected.equals(result)) throw new IOException("result_mismatch");
        lastResult = expected;
        publish(queue.remove().put("ack_received_ns", Long.toString(System.nanoTime() - origin))
                .put("outcome", expected.path("status").asText().equals("rejected") ? "rejected" : "ok")
                .put("ack_level", "handler").put("content_verified", true));
        issued = 0;
        completed++;
        acknowledged = row.path("sequence").asInt();
        notifyAll();
    }

    synchronized void results(JsonNode frame, ObjectNode reply, ObjectNode trace) throws IOException {
        var results = frame.path("results");
        if (!frame.path("events").isEmpty() || results.size() > 1) throw new IOException("direction");
        for (var result : results) {
            accept(result);
            reply.set("result_ack", results);
            trace.put("result_id", result.path("correlation_id").asText())
                    .put("result_ns", Long.toString(System.nanoTime() - origin));
            if (policy != null) trace.set("policy_result", result);
        }
    }

    synchronized void exchange(JsonNode frame, ObjectNode reply, ObjectNode trace, int holdMs) throws IOException {
        results(frame, reply, trace);
        // Stream transports remain open. A long poll has its own bounded wait and only waits for an empty request.
        boolean stream = trace.has("session") && !trace.has("command_wait_ms");
        boolean canWait = holdMs > 0 && frame.path("results").isEmpty();
        if (stream || canWait) {
            long start = System.nanoTime();
            long budget = TimeUnit.MILLISECONDS.toNanos(holdMs);
            boolean parked = false;
            while (!stopping && queue.isEmpty() && completed + dropped < sample.count()) {
                try {
                    if (stream) {
                        wait();
                    } else {
                        long remaining = budget - (System.nanoTime() - start);
                        if (remaining <= 0) break;
                        parked = true;
                        TimeUnit.NANOSECONDS.timedWait(this, remaining);
                    }
                } catch (InterruptedException stopped) {
                    Thread.currentThread().interrupt();
                    throw new IOException(stopped);
                }
            }
            if (stopping) throw new IOException("poll_stopped");
            if (canWait) {
                long waited = parked ? System.nanoTime() - start : 0;
                trace.put("poll_wait_ns", Long.toString(waited))
                        .put("poll_outcome", !queue.isEmpty() ? "command" : waited >= budget ? "timeout" : "immediate");
            }
        }
        trace.put("queued", queue.size());
        if (!queue.isEmpty()) issue(reply, trace, frame.path("snapshot_sequence").asText());
    }

    private ObjectNode issue(ObjectNode reply, ObjectNode trace, String batch) {
        var row = queue.getFirst();
        if (issued > 0) publish(row.deepCopy().put("outcome", "timeout").put("reason_code", "no_ack"));
        var message = sample.at(row.path("sequence").asInt() - 1);
        String key = message.path("correlation_id").asText();
        var command = reply.putArray("commands").addObject().put("command_id", key).put("device_id", "lab")
                .put("type", "policy_sync").put("send_index", issued);
        command.set("benchmark", message);
        long now = System.nanoTime() - origin;
        long wait = now - row.path("submitted_ns").asLong();
        maxWait = Math.max(maxWait, wait);
        trace.put("issued_ns", Long.toString(now)).put("wait_ns", Long.toString(wait))
                .put("command_id", key).put("send_index", issued);
        if (identity.has("generation")) row.put("payload_sha256", message.path("content_sha256").asText());
        row.put("send_index", issued++).put("batch_id", batch)
                .put("batch_count", 1).put("encoded_bytes", Integer.toString(wire.size(message)))
                .put("framed_bytes", Integer.toString(wire.encode(reply).length));
        return row;
    }

    synchronized boolean resumable(int position) {
        return position >= acknowledged && position <= emitted;
    }

    synchronized byte @Nullable [] nextEvent(int lastSent, ObjectNode reply, ObjectNode trace) throws IOException {
        long start = System.nanoTime();
        long heartbeat = TimeUnit.MILLISECONDS.toNanos(200);
        while (!stopping && (queue.isEmpty() || queue.getFirst().path("sequence").asInt() <= lastSent)) {
            long remaining = heartbeat - (System.nanoTime() - start);
            if (remaining <= 0) return null;
            try {
                TimeUnit.NANOSECONDS.timedWait(this, remaining);
            } catch (InterruptedException stopped) {
                Thread.currentThread().interrupt();
                return null;
            }
        }
        if (stopping) return null;
        int next = queue.getFirst().path("sequence").asInt();
        if (next != acknowledged + 1) throw new IOException("sse_gap");
        var row = issue(reply, trace, "sse-" + next + "-" + issued);
        emitted = next;
        var bytes = PollServer.event(next, wire.encode(reply));
        row.put("framed_bytes", Integer.toString(bytes.length));
        trace.put("id", next).put("queued", queue.size());
        return bytes;
    }

    synchronized void stopWaiting() {
        stopping = true;
        notifyAll();
    }

    void finish() throws IOException {
        producer.interrupt();
        try {
            producer.join();
        } catch (InterruptedException stopped) {
            Thread.currentThread().interrupt();
            throw new IOException(stopped);
        }
        for (var row : queue) publish(row.put("outcome", "timeout").put("reason_code", "drain_elapsed"));
        var totals = JSON.createObjectNode().put("queue_peak", peak).put("dropped", Integer.toString(dropped))
                .put("wait_max_ns", Long.toString(maxWait));
        Files.write(Path.of("commands.json"), JSON.writeValueAsBytes(totals));
    }
}
