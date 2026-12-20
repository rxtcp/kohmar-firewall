package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import org.jspecify.annotations.Nullable;
import org.kohmar.web.experiment.application.StudyPlanner;
import org.kohmar.web.experiment.domain.ExperimentId;
import org.kohmar.web.experiment.domain.Study.Origin;
import org.kohmar.web.experiment.domain.Study.Plan;
import org.kohmar.web.experiment.domain.Study.Preview;
import org.kohmar.web.experiment.domain.Study.Rejected;
import org.kohmar.web.experiment.domain.Study.Unit;
import org.kohmar.web.experiment.domain.StudyMatrix;
import org.kohmar.web.experiment.domain.StudyMatrix.Factors;
import org.kohmar.web.experiment.domain.StudyMatrix.Limits;
import org.kohmar.web.experiment.domain.StudyMatrix.Schedule;
import org.kohmar.web.experiment.domain.StudyMatrix.Variant;
import org.kohmar.web.experiment.domain.StudyQuota;
import org.kohmar.web.experiment.infrastructure.filesystem.StudyEnvironment;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

@Component
class T01Planner implements StudyPlanner {
    private final Path directory;
    private final StudyEnvironment environment;
    private final ObjectMapper json;

    T01Planner(@Value("${kohmar.interaction.root:../..}") String root, StudyEnvironment environment, ObjectMapper json) {
        directory = Path.of(root).resolve("contracts/benchmark/v1");
        this.environment = environment;
        this.json = json;
    }

    private byte[] resource(String name) {
        try {
            return Files.readAllBytes(directory.resolve(name + ".json"));
        } catch (IOException error) {
            throw new Rejected("unavailable", "contract");
        }
    }

    @Override public String example() {
        return new String(resource("request"), StandardCharsets.UTF_8);
    }

    private static List<Integer> numbers(JsonNode node) {
        return node.valueStream().map(JsonNode::asInt).toList();
    }

    private StudyMatrix matrix(ObjectNode request, ObjectNode profile) {
        var load = request.path("workload");
        var variants = request.path("variants").valueStream().map(n -> n.path("profile").asText()).toList();
        var input = new Factors(variants, numbers(load.path("payload_bytes")), numbers(load.path("rate_per_second")),
                numbers(load.path("devices")));
        var timing = request.path("timing");
        var schedule = new Schedule(timing.path("warmup_s").asInt(), timing.path("measure_s").asInt(),
                timing.path("drain_s").asInt(), timing.path("cooldown_s").asInt(), request.path("repetitions").asInt(),
                Long.parseUnsignedLong(request.path("order_seed").asText()));
        if (schedule.warmup() + schedule.measure() + schedule.drain() + schedule.cooldown() > 80)
            throw new Rejected("quota", "timing");
        var quotas = profile.path("quotas");
        var limits = new Limits(quotas.path("max_runs").asInt(), quotas.path("max_messages").asLong(),
                Math.min(environment.space(), StudyQuota.OWNER.bytes()));
        return StudyMatrix.plan(input, schedule, limits, v -> {
            if (v.devices() != 1) return "one_device_only";
            if (v.size() > 7600) return "body_limit";
            long bytes = (long) v.rate() * schedule.measure() * (v.size() * 2L + 2048);
            if (bytes > 64L << 20) return "memory_limit";
            if (bytes * schedule.repetitions() > quotas.path("disk_mib").asLong() << 20) return "disk_limit";
            return "";
        });
    }

    private static ObjectNode single(ObjectNode request, Variant variant) {
        var parameters = request.deepCopy();
        var selected = request.path("variants").valueStream()
                .filter(v -> v.path("profile").asText().equals(variant.transport())).findFirst().orElseThrow();
        parameters.putArray("variants").add(selected);
        var load = (ObjectNode) parameters.path("workload");
        load.putArray("payload_bytes").add(variant.size());
        load.putArray("rate_per_second").add(variant.rate());
        load.putArray("devices").add(variant.devices());
        return parameters;
    }

    private Preview resolve(Contract contract, ObjectNode request, ObjectNode profile) {
        var matrix = matrix(request, profile);
        var normalized = json.createObjectNode().put("schema_version", 1);
        normalized.set("parameters", Manifest.defaults(request));
        normalized.set("settings", profile);
        if (matrix.variants().size() > 1 || !matrix.excluded().isEmpty()) {
            normalized.put("scheduler_version", 1);
            normalized.set("exclusions", json.valueToTree(matrix.excluded()));
            normalized.set("order", json.valueToTree(matrix.order()));
        }
        var units = new ArrayList<Unit>();
        var inputs = json.createArrayNode();
        var schedules = json.createArrayNode();
        for (var variant : matrix.variants()) {
            var manifest = contract.create(single(request, variant), profile);
            inputs.add(manifest.path("inputs_sha256"));
            schedules.add(manifest.path("schedule_sha256"));
            units.add(new Unit(manifest.path("runs").path(0).path("variant_id").asText(),
                    manifest.toString(), manifest.path("plan").toString()));
        }
        var digest = Contract.digest(normalized);
        ObjectNode proof = json.valueToTree(environment.describe());
        proof.put("plan_sha256", digest).put("profile_sha256", Contract.digest(profile))
                .put("inputs_sha256", Contract.digest(inputs)).put("schedule_sha256", Contract.digest(schedules))
                .put("order_sha256", Contract.digest(json.valueToTree(matrix.order())))
                .put("generator_version", request.path("workload").path("generator_version").asText())
                .put("scheduler_version", "1");
        return new Preview(new String(Contract.canonical(request), StandardCharsets.UTF_8), normalized.toString(),
                digest, matrix, List.copyOf(units), proof.toString(), Contract.digest(proof));
    }

    @Override public Preview preview(byte[] bytes) {
        if (bytes.length > 65536) throw new Rejected("size", "request");
        var contract = new Contract(resource("schema"));
        try {
            return resolve(contract, contract.read("request", bytes), contract.read("profile", resource("profile")));
        } catch (IllegalArgumentException error) {
            String cause = Objects.toString(error.getMessage(), "");
            if (cause.endsWith(" /stand_profile")) throw new Rejected("forbidden", "stand_profile");
            String field = cause.contains(" /") ? cause.substring(cause.indexOf('/') + 1) : "workload";
            if (!field.matches("[a-z_0-9/]{1,80}") || cause.startsWith("unknown")) field = "request";
            throw new Rejected(cause.startsWith("capacity") ? "quota" : "invalid", field);
        }
    }

    @Override public Plan freeze(ExperimentId id, Preview preview, @Nullable Origin origin) {
        return StudyManifest.freeze(json, id, preview, origin);
    }
}
