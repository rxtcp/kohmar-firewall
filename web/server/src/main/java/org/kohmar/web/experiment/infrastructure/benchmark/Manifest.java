package org.kohmar.web.experiment.infrastructure.benchmark;

import java.time.Instant;
import java.util.HashSet;
import java.util.Set;
import org.kohmar.web.experiment.domain.ExperimentId;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

final class Manifest {
    private static final JsonNodeFactory JSON = JsonNodeFactory.instance;

    private Manifest() {}

    static void validatePlan(ObjectNode plan, String path) {
        String prefix = path + "/parameters/";
        var request = plan.path("parameters");
        for (String key : new String[]{"fault_profile", "resource_profile"})
            if (!request.has(key)) throw new IllegalArgumentException("required " + prefix + key);
        if (!request.path("resource_profile").equals(plan.path("settings").path("resource_profile")))
            throw new IllegalArgumentException("combination " + path + "/settings/resource_profile");
        var load = request.path("workload");
        var limits = plan.path("settings").path("quotas");
        var timing = request.path("timing");
        int repeats = request.path("repetitions").asInt();
        String scenario = request.path("scenario").path("id").asText();
        int devices = load.path("devices").path(0).asInt();
        if (request.path("variants").size() != 1 || load.path("devices").size() != 1 ||
                (!scenario.equals("S09") && devices != 1) || load.path("payload_bytes").size() != 1 ||
                load.path("rate_per_second").size() != 1)
            throw new IllegalArgumentException("combination " + prefix + "workload");
        var transport = plan.path("settings").path("transport");
        int interval = transport.path("poll_ms").asInt();
        var profile = request.path("variants").path(0).path("profile").asText();
        String adapter = request.path("variants").path(0).path("adapter").asText();
        boolean nativeCall = NativeProfiles.supports(adapter);
        boolean mmap = adapter.equals("T07");
        boolean mqtt = adapter.equals("T10");
        boolean local = mmap || adapter.equals("T06") || adapter.equals("T12");
        boolean unary = adapter.equals("T17");
        boolean cold = unary && profile.equals("unary-cold");
        boolean grpc = adapter.equals("T05") || adapter.equals("T13") || unary;
        boolean tcp = adapter.equals("T16");
        boolean curve = adapter.equals("T18");
        boolean quic = adapter.equals("T19");
        boolean rabbit = adapter.equals("T20");
        boolean kafka = adapter.equals("T21");
        boolean nats = adapter.equals("T22");
        boolean tls13 = quic || rabbit || kafka || nats;
        boolean stream = mqtt || local || grpc || tcp || curve || tls13 || adapter.equals("T03") || adapter.equals("T04");
        boolean longPoll = adapter.equals("T14");
        boolean sseRest = adapter.equals("T15");
        boolean waitingForCommand = (longPoll || sseRest) && load.path("direction").asText().equals("java_to_cpp");
        String protocol = mqtt ? "mqtt" : nativeCall ? NativeProfiles.protocol(adapter)
                : mmap ? "mmap" : local ? "uds" : grpc ? "grpc" : tcp ? "tcp" : curve ? "zmq" : quic ? "quic" : rabbit ? "rabbitmq" : kafka ? "kafka" : nats ? "nats" : stream ? "wss" : "https";
        if (transport.has("native_abi") != nativeCall || !transport.path("ack").asText().equals(nativeCall ? "local" : "handler")
                || !transport.path("client").asText().equals(nativeCall ? "java" : "cpp")
                || transport.has("mqtt_qos") != mqtt
                || transport.has("nats_delivery") != nats
                || nats && !profile.equals("nats-" + transport.path("nats_delivery").asText())
                || transport.has("hold_ms") != longPoll
                || transport.path("connection").asText().equals("cold") != cold
                || transport.has("notification") != sseRest
                || mqtt && !profile.equals("mqtt-qos" + transport.path("mqtt_qos").asInt())
                || transport.has("ring_abi") != mmap || transport.has("slot_capacity") != mmap
                || transport.has("certificate_profile") == (local || nativeCall || curve)
                || transport.has("key_profile") != curve
                || transport.path("security").asText().equals("curve") != curve
                || transport.path("security").asText().equals("mtls13") != tls13
                || (nativeCall ? !transport.path("security").asText().equals("agent_process") :
                    transport.path("security").asText().equals("same_uid") != local
                    || transport.path("security").asText().equals("agent_process")))
            throw new IllegalArgumentException("combination " + path + "/settings/transport");
        if (!transport.path("protocol").asText().equals(protocol)
                || !transport.path("method").asText().equals(nativeCall ? "call" : unary ? "unary" : stream ? "stream" : "POST")
                || transport.path("batch_limit").asInt() != (nativeCall ? 4 : stream ? 1 : 64)
                || !transport.path("initial_poll").asText().equals(stream || nativeCall ? "none" : "immediate")
                || !transport.path("missed_tick").asText().equals(stream || nativeCall || waitingForCommand ? "none" : "skip")
                || ((stream || nativeCall) && interval != 0))
            throw new IllegalArgumentException("combination " + path + "/settings/transport");
        if ((longPoll || sseRest) && interval != (waitingForCommand ? 0 : 500))
            throw new IllegalArgumentException("combination " + path + "/settings/transport/poll_ms");
        if (!nativeCall && !stream && !longPoll && !sseRest && interval != 2000 && (!profile.equals("controlled") || (interval != 100 && interval != 500)))
            throw new IllegalArgumentException("combination " + path + "/settings/transport/poll_ms");
        if ((stream || longPoll || sseRest || profile.equals("poll-v1")) && (!transport.path("security").asText().equals(local ? "same_uid" : curve ? "curve" : tls13 ? "mtls13" : "mtls")
                || !transport.path("connection").asText().equals(cold ? "cold" : "reuse")
                || !transport.path("compression").asText().equals("off")))
            throw new IllegalArgumentException("combination " + path + "/settings/transport");
        int rate = Inputs.offeredRate(load);
        int size = load.path("payload_bytes").path(0).asInt();
        long count = (long) rate * timing.path("measure_s").asInt();
        if (scenario.equals("S05") && count > 512)
            throw new IllegalArgumentException("capacity " + prefix + "workload");
        if (scenario.equals("S06") && count < 4)
            throw new IllegalArgumentException("capacity " + prefix + "workload");
        if (scenario.equals("S09") && (rate > 10000 || count < devices))
            throw new IllegalArgumentException("capacity " + prefix + "workload");
        long seconds = timing.path("warmup_s").asInt() + timing.path("measure_s").asInt()
                + timing.path("drain_s").asInt() + timing.path("cooldown_s").asInt();
        long available = 1000L * (timing.path("measure_s").asLong() + timing.path("drain_s").asLong());
        if (load.path("direction").asText().equals("java_to_cpp") && count * interval >= available)
            throw new IllegalArgumentException("capacity " + prefix + "timing");
        int deadline = limits.path("deadline_s").asInt();
        if (seconds > deadline || (!endurance(request) && (deadline > 600 || limits.path("disk_mib").asInt() > 1024)))
            throw new IllegalArgumentException("capacity " + prefix + "timing");
        if (repeats > limits.path("max_runs").asInt() || count * repeats > limits.path("max_messages").asInt()
                || count * repeats * (size * 2L + 512) > (limits.path("disk_mib").asLong() << 20))
            throw new IllegalArgumentException("capacity " + prefix + "repetitions");
    }

    static boolean endurance(JsonNode request) {
        var scenario = request.path("scenario");
        return scenario.path("id").asText().equals("S10")
                && Set.of("24h", "72h").contains(scenario.path("duration_profile").asText());
    }

    private static String variantId(ObjectNode plan) {
        var variant = plan.deepCopy();
        ((ObjectNode) variant.path("parameters")).remove("repetitions");
        return Contract.digest(variant);
    }

    static void validate(ObjectNode document, String path) {
        var plan = (ObjectNode) document.path("plan");
        var params = plan.path("parameters");
        if (!params.equals(defaults((ObjectNode) document.path("request"))))
            throw new IllegalArgumentException("mismatch " + path + "/request");
        boolean root = document.path("relation").asText().equals("root");
        if (!root && !document.has("parent_study_id"))
            throw new IllegalArgumentException("required " + path + "/parent_study_id");
        if (root && document.has("parent_study_id") || document.path("study_id").equals(document.path("parent_study_id")))
            throw new IllegalArgumentException("combination " + path + "/parent_study_id");
        if (!Contract.digest(plan).equals(document.path("plan_sha256").asText()))
            throw new IllegalArgumentException("checksum " + path + "/plan_sha256");
        var runs = document.path("runs");
        if (runs.size() != params.path("repetitions").asInt())
            throw new IllegalArgumentException("length " + path + "/runs");
        String id = variantId(plan);
        long count = params.path("timing").path("measure_s").asLong()
                * Inputs.offeredRate(params.path("workload"));
        var seen = new HashSet<String>();
        var samples = JSON.arrayNode();
        var schedules = JSON.arrayNode();
        for (int i = 0; i < runs.size(); i++) {
            var run = runs.path(i);
            String prefix = path + "/runs/" + i + "/";
            for (String key : new String[]{"run_id", "attempt_id"})
                if (!seen.add(run.path(key).asText())) throw new IllegalArgumentException("duplicate " + prefix + key);
            if (run.path("repeat_index").asInt() != i)
                throw new IllegalArgumentException("mismatch " + prefix + "repeat_index");
            if (!run.path("variant_id").asText().equals(id))
                throw new IllegalArgumentException("checksum " + prefix + "variant_id");
            if (!run.path("count").asText().equals(Long.toString(count)))
                throw new IllegalArgumentException("mismatch " + prefix + "count");
            samples.add(run.path("inputs_sha256"));
            schedules.add(run.path("schedule_sha256"));
        }
        if (!Contract.digest(samples).equals(document.path("inputs_sha256").asText()))
            throw new IllegalArgumentException("checksum " + path + "/inputs_sha256");
        if (!Contract.digest(schedules).equals(document.path("schedule_sha256").asText()))
            throw new IllegalArgumentException("checksum " + path + "/schedule_sha256");
    }

    static ObjectNode defaults(ObjectNode request) {
        var defaults = request.deepCopy();
        if (!defaults.has("fault_profile")) defaults.put("fault_profile", "none");
        if (!defaults.has("resource_profile")) defaults.put("resource_profile", "smoke");
        return defaults;
    }

    private static String nextId() {
        return ExperimentId.generate(Instant.now()).toString();
    }

    static ObjectNode manifest(ObjectNode request, ObjectNode plan) {
        var load = request.path("workload");
        int repeats = request.path("repetitions").asInt();
        int rate = Inputs.offeredRate(load);
        int size = load.path("payload_bytes").path(0).asInt();
        long count = (long) rate * request.path("timing").path("measure_s").asInt();
        var study = JSON.objectNode().put("schema_version", 1).put("study_id", nextId())
                .put("relation", "root").put("plan_sha256", Contract.digest(plan));
        study.set("request", request.deepCopy());
        study.set("plan", plan);
        var runs = study.putArray("runs");
        var schedules = JSON.arrayNode();
        var samples = JSON.arrayNode();
        String variantId = variantId(plan);
        for (int i = 0; i < repeats; i++) {
            var sample = new Inputs.Sample(Long.parseUnsignedLong(load.path("seed").asText()), i, load.path("corpus").asText(),
                    size, Math.toIntExact(count), rate, request.path("scenario").path("id").asText(), load.path("devices").path(0).asInt());
            var run = runs.addObject().put("variant_id", variantId).put("run_id", nextId())
                    .put("attempt_id", nextId()).put("repeat_index", i).put("count", Long.toString(count))
                    .put("inputs_sha256", sample.inputsHash()).put("schedule_sha256", sample.scheduleHash());
            schedules.add(run.path("schedule_sha256"));
            samples.add(run.path("inputs_sha256"));
        }
        return study.put("schedule_sha256", Contract.digest(schedules)).put("inputs_sha256", Contract.digest(samples));
    }
}
