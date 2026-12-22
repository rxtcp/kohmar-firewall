package org.kohmar.web.experiment.infrastructure.benchmark;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import org.kohmar.web.experiment.domain.Study;
import org.kohmar.web.experiment.domain.Study.Level;
import org.kohmar.web.experiment.domain.Study.Preview;
import org.kohmar.web.experiment.domain.Study.Rejected;
import org.kohmar.web.experiment.domain.Study.Unit;
import org.kohmar.web.experiment.domain.StudyMatrix;
import org.kohmar.web.experiment.domain.StudyMatrix.Factors;
import org.kohmar.web.experiment.domain.StudyMatrix.Limits;
import org.kohmar.web.experiment.domain.StudyMatrix.Schedule;
import org.kohmar.web.experiment.domain.StudyMatrix.Variant;
import org.kohmar.web.experiment.domain.StudyQuota;
import org.kohmar.web.experiment.domain.Transport;
import org.kohmar.web.experiment.infrastructure.filesystem.StudyEnvironment;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

final class T01Planner {
    private final StudyEnvironment environment;
    private final ObjectMapper json;

    T01Planner(StudyEnvironment environment, ObjectMapper json) {
        this.environment = environment;
        this.json = json;
    }

    private static List<Integer> numbers(JsonNode node) {
        return node.valueStream().map(JsonNode::asInt).toList();
    }

    private static String key(JsonNode choice) {
        String adapter = choice.path("adapter").asText();
        return switch (adapter) {
            case "T01", "T10", "T17", "T22" -> choice.path("profile").asText();
            default -> adapter;
        };
    }

    private StudyMatrix matrix(ObjectNode request, ObjectNode profile, JsonNode catalog) {
        var load = request.path("workload");
        var variants = request.path("variants").valueStream().map(T01Planner::key).toList();
        var input = new Factors(variants, numbers(load.path("payload_bytes")), numbers(load.path("rate_per_second")),
                numbers(load.path("devices")));
        var timing = request.path("timing");
        var schedule = new Schedule(timing.path("warmup_s").asInt(), timing.path("measure_s").asInt(),
                timing.path("drain_s").asInt(), timing.path("cooldown_s").asInt(), request.path("repetitions").asInt(),
                Long.parseUnsignedLong(request.path("order_seed").asText()));
        int seconds = schedule.warmup() + schedule.measure() + schedule.drain() + schedule.cooldown();
        var scenario = request.path("scenario");
        boolean endurance = Manifest.endurance(request);
        if (!endurance && seconds > 80) throw new Rejected("quota", "timing");
        boolean scheduled = scenario.isObject();
        String tier = profile.path("resource_profile").asText();
        var details = catalog.path("scenarios").valueStream().filter(item -> item.path("id").equals(scenario.path("id")))
                .findFirst().orElse(catalog.path("scenarios"));
        var caps = catalog.path("resource_profiles").path(tier);
        if (scheduled && (!scenario.path("version").equals(catalog.path("version")) || !details.isObject()
                || !caps.isObject() || details.path("resource_profiles").valueStream().noneMatch(entry -> entry.asText().equals(tier))))
            throw new Rejected("invalid", "scenario");
        if (scheduled && !endurance && seconds > caps.path("max_seconds").asInt())
            throw new Rejected("quota", "timing");
        var duration = details.path("duration_profiles").path(scenario.path("duration_profile").asText());
        if (endurance && duration.path("seconds").asInt() != schedule.measure()) throw new Rejected("invalid", "timing");
        if (scheduled && details.path("placements").valueStream().noneMatch(entry -> entry.equals(request.path("placement"))))
            throw new Rejected("invalid", "placement");
        var quotas = profile.path("quotas");
        var limits = new Limits(quotas.path("max_runs").asInt(), quotas.path("max_messages").asLong(),
                Math.min(environment.space(), StudyQuota.OWNER.bytes()));
        boolean scale = scenario.path("id").asText().equals("S09");
        boolean ratePerDevice = !scale || load.path("rate_basis").asText().equals("per_device");
        var matrix = StudyMatrix.plan(input, schedule, limits, scenario.path("id").asText().equals("S01"), ratePerDevice, v -> {
            var choice = request.path("variants").valueStream().filter(item -> key(item).equals(v.transport()))
                    .findFirst().orElseThrow();
            String adapter = choice.path("adapter").asText();
            if (endurance) {
                if (details.path("duration_variants").valueStream().noneMatch(item -> item.path("adapter").equals(choice.path("adapter"))
                        && item.path("profile").equals(choice.path("profile")))) return "duration_variant";
                if (v.rate() > duration.path("max_rate").asInt() || v.size() > duration.path("max_payload_bytes").asInt())
                    return "duration_workload";
            }
            if (scheduled && details.path("adapters").valueStream().noneMatch(entry -> entry.asText().equals(adapter)))
                return "scenario_adapter";
            long rate = (long) v.rate() * (ratePerDevice ? v.devices() : 1);
            if (scheduled && (rate > caps.path("max_rate").asInt() || v.devices() > caps.path("max_devices").asInt()))
                return "resource_profile";
            if (details.has("max_messages") && rate * schedule.measure() > details.path("max_messages").asLong())
                return "scenario_limit";
            if (!scale && v.devices() != 1) return "one_device_only";
            if (scale && rate * schedule.measure() < v.devices()) return "not_enough_events_for_sources";
            if (v.size() > 7600) return "body_limit";
            long bytes = rate * schedule.measure() * (v.size() * 2L + 2048);
            if (!endurance && bytes > 64L << 20) return "memory_limit";
            if (bytes * schedule.repetitions() > quotas.path("disk_mib").asLong() << 20) return "disk_limit";
            return "";
        });
        if (!endurance) return matrix;
        // The resource journal and free space reserve are needed even at a low event rate.
        long bytes = matrix.bytes() + (448L << 20) * matrix.order().size() * Study.MAX_ATTEMPTS;
        if (bytes > limits.bytes()) throw new Rejected("quota", "bytes");
        return new StudyMatrix(matrix.variants(), matrix.excluded(), matrix.order(), matrix.messages(), matrix.seconds(), bytes);
    }

    private static ObjectNode single(ObjectNode request, Variant variant) {
        var parameters = request.deepCopy();
        var selected = request.path("variants").valueStream()
                .filter(v -> key(v).equals(variant.transport())).findFirst().orElseThrow();
        parameters.putArray("variants").add(selected);
        var load = (ObjectNode) parameters.path("workload");
        load.putArray("payload_bytes").add(variant.size());
        load.putArray("rate_per_second").add(variant.rate());
        load.putArray("devices").add(variant.devices());
        return parameters;
    }

    Preview resolve(Contract contract, ObjectNode request, ObjectNode profile, JsonNode catalog) {
        for (var choice : request.path("variants")) {
            Transport.require(choice.path("adapter").asText(), choice.path("codec").asText(), choice.path("profile").asText());
        }
        boolean commands = request.path("workload").path("direction").asText().equals("java_to_cpp");
        profile.put("resource_profile", request.path("resource_profile").asText("smoke"));
        if (Manifest.endurance(request)) {
            var timing = request.path("timing");
            int seconds = timing.path("warmup_s").asInt() + timing.path("measure_s").asInt()
                    + timing.path("drain_s").asInt() + timing.path("cooldown_s").asInt();
            profile.withObjectProperty("quotas").put("deadline_s", seconds + 600)
                    .put("startup_s", 120).put("max_messages", 1_000_000).put("disk_mib", 4096);
        }
        if (request.path("variants").size() == 1
                && request.path("variants").path(0).path("profile").asText().equals("controlled"))
            ((ObjectNode) profile.path("transport")).put("poll_ms", commands ? 100 : 500);
        var matrix = matrix(request, profile, catalog);
        var normalized = json.createObjectNode().put("schema_version", 1);
        normalized.set("parameters", Manifest.defaults(request));
        normalized.set("settings", profile);
        if (request.has("scenario")) normalized.put("scenario_catalog_sha256", Contract.digest(catalog));
        if (matrix.variants().size() > 1 || !matrix.excluded().isEmpty()) {
            normalized.put("scheduler_version", 1);
            normalized.set("exclusions", json.valueToTree(matrix.excluded()));
            normalized.set("order", json.valueToTree(matrix.order()));
        }
        var units = new ArrayList<Unit>();
        var adapters = new ArrayList<String>();
        var inputs = json.createArrayNode();
        var schedules = json.createArrayNode();
        for (var variant : matrix.variants()) {
            var settings = profile.deepCopy();
            var parameters = single(request, variant);
            String adapter = parameters.path("variants").path(0).path("adapter").asText();
            adapters.add(adapter);
            if (!variant.transport().equals("poll-v1"))
                ((ObjectNode) settings.path("transport")).put("poll_ms", commands ? 100 : 500);
            if (adapter.equals("T14") || adapter.equals("T15")) {
                var transport = (ObjectNode) settings.path("transport");
                if (adapter.equals("T14")) transport.put("hold_ms", 750);
                else transport.put("notification", "sse");
                transport.put("poll_ms", commands ? 0 : 500).put("missed_tick", commands ? "none" : "skip");
                if (request.path("variants").size() == 1) normalized.set("settings", settings);
                else normalized.withObjectProperty("transports").set(variant.transport(), transport);
            }
            if (NativeProfiles.supports(adapter)) {
                var transportSettings = (ObjectNode) settings.path("transport");
                transportSettings.put("protocol", NativeProfiles.protocol(adapter)).put("method", "call").put("security", "agent_process")
                        .put("client", "java").put("ack", "local").put("native_abi", 1).put("poll_ms", 0)
                        .put("batch_limit", 4).put("initial_poll", "none").put("missed_tick", "none").remove("certificate_profile");
                if (request.path("variants").size() == 1) normalized.set("settings", settings);
                else normalized.withObjectProperty("transports").set(variant.transport(), transportSettings);
            }
            if (java.util.Set.of("T03", "T04", "T05", "T06", "T07", "T10", "T12", "T13", "T16", "T17", "T18", "T19", "T20", "T21", "T22").contains(adapter)) {
                var transportSettings = (ObjectNode) settings.path("transport");
                boolean mmap = variant.transport().equals("T07");
                boolean local = mmap || adapter.equals("T06") || adapter.equals("T12");
                boolean mqtt = adapter.equals("T10");
                boolean unary = adapter.equals("T17");
                boolean curve = adapter.equals("T18");
                boolean quic = adapter.equals("T19");
                boolean rabbit = adapter.equals("T20");
                boolean kafka = adapter.equals("T21");
                boolean nats = adapter.equals("T22");
                boolean grpc = adapter.equals("T05") || adapter.equals("T13") || unary;
                String protocol = mqtt ? "mqtt" : mmap ? "mmap" : local ? "uds" : grpc ? "grpc" : adapter.equals("T16") ? "tcp" : curve ? "zmq" : quic ? "quic" : rabbit ? "rabbitmq" : kafka ? "kafka" : nats ? "nats" : "wss";
                transportSettings.put("protocol", protocol).put("method", unary ? "unary" : "stream")
                        .put("poll_ms", 0).put("batch_limit", 1).put("initial_poll", "none").put("missed_tick", "none");
                if (unary && variant.transport().equals("unary-cold")) transportSettings.put("connection", "cold");
                if (local) transportSettings.put("security", "same_uid").remove("certificate_profile");
                if (quic || rabbit || kafka || nats) transportSettings.put("security", "mtls13");
                if (curve) transportSettings.put("security", "curve").put("key_profile", "curve-fixture").remove("certificate_profile");
                if (mmap) transportSettings.put("ring_abi", 1).put("slot_capacity", 8);
                if (nats) transportSettings.put("nats_delivery", variant.transport().substring("nats-".length()));
                if (mqtt) transportSettings.put("mqtt_qos", Integer.parseInt(variant.transport().substring("mqtt-qos".length())));
                if (request.path("variants").size() == 1) normalized.set("settings", settings);
                else normalized.withObjectProperty("transports").set(variant.transport(), settings.path("transport"));
            }
            if (request.path("variants").size() > 1)
                normalized.withObjectProperty("periods_ms").put(variant.transport(), settings.path("transport").path("poll_ms").asInt());
            var manifest = contract.create(parameters, settings);
            inputs.add(manifest.path("inputs_sha256"));
            schedules.add(manifest.path("schedule_sha256"));
            units.add(new Unit(manifest.path("runs").path(0).path("variant_id").asText(),
                    manifest.toString(), manifest.path("plan").toString()));
        }
        var digest = Contract.digest(normalized);
        ObjectNode proof = json.valueToTree(environment.transport(adapters));
        proof.put("plan_sha256", digest).put("profile_sha256", Contract.digest(profile))
                .put("inputs_sha256", Contract.digest(inputs)).put("schedule_sha256", Contract.digest(schedules))
                .put("order_sha256", Contract.digest(json.valueToTree(matrix.order())))
                .put("generator_version", request.path("workload").path("generator_version").asText())
                .put("scheduler_version", "1");
        return new Preview(Level.TRANSPORT, new String(Contract.canonical(request), StandardCharsets.UTF_8), normalized.toString(),
                digest, matrix, List.copyOf(units), proof.toString(), Contract.digest(proof));
    }
}
