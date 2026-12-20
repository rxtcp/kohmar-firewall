package org.kohmar.web.experiment.infrastructure.benchmark;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.kohmar.web.experiment.domain.CodecFormat;
import org.kohmar.web.experiment.domain.ExperimentId;
import org.kohmar.web.experiment.domain.Study.Level;
import org.kohmar.web.experiment.domain.Study.Preview;
import org.kohmar.web.experiment.domain.Study.Rejected;
import org.kohmar.web.experiment.domain.Study.Unit;
import org.kohmar.web.experiment.domain.StudyMatrix;
import org.kohmar.web.experiment.domain.StudyMatrix.Variant;
import org.kohmar.web.experiment.domain.StudyQuota;
import org.kohmar.web.experiment.infrastructure.filesystem.StudyEnvironment;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

final class CodecPlanner {
    private final StudyEnvironment environment;
    private final ObjectMapper json;

    CodecPlanner(StudyEnvironment environment, ObjectMapper json) {
        this.environment = environment;
        this.json = json;
    }

    private static String nextId() {
        return ExperimentId.generate(Instant.now()).toString();
    }

    private ObjectNode unit(ObjectNode request, JsonNode settings, Variant variant) {
        var parameters = request.deepCopy();
        var selected = request.path("variants").valueStream()
                .filter(v -> v.path("adapter").asText().equals(variant.transport())).findFirst().orElseThrow();
        parameters.putArray("variants").add(selected);
        var load = (ObjectNode) parameters.path("workload");
        load.putArray("payload_bytes").add(variant.size());
        var plan = json.createObjectNode().put("schema_version", 1);
        plan.set("parameters", parameters);
        plan.set("settings", settings);
        var document = json.createObjectNode().put("schema_version", 1).put("plan_sha256", Contract.digest(plan));
        document.set("plan", plan);
        document.set("request", parameters);
        var runs = document.putArray("runs");
        var inputs = json.createArrayNode();
        var corpus = load.path("corpus").asText();
        long seed = Long.parseUnsignedLong(load.path("seed").asText());
        var variantId = Contract.digest(plan);
        for (int repeat = 0; repeat < parameters.path("repetitions").asInt(); ++repeat) {
            var message = Inputs.message(seed, repeat, 0, corpus, variant.size());
            var digest = Contract.digest(message);
            if (Contract.canonical(message).length > settings.path("max_frame_bytes").asInt())
                throw new Rejected("quota", "payload_bytes");
            inputs.add(digest);
            runs.addObject().put("run_id", nextId()).put("attempt_id", nextId()).put("variant_id", variantId)
                    .put("repeat_index", repeat).put("inputs_sha256", digest).set("source", message);
        }
        return document.put("inputs_sha256", Contract.digest(inputs));
    }

    Preview resolve(ObjectNode request, JsonNode settings) {
        var codecs = request.path("variants").valueStream().map(item -> {
            var format = CodecFormat.require(item.path("adapter").asText());
            if (!format.codec().equals(item.path("codec").asText())) throw new Rejected("invalid", "variants");
            return format.value();
        }).toList();
        var load = request.path("workload");
        var sizes = load.path("payload_bytes").valueStream().map(JsonNode::asInt).toList();
        for (int size : sizes) {
            boolean valid = switch (load.path("corpus").asText()) {
                case "empty" -> size == 0;
                case "bytes" -> true;
                default -> size >= 128;
            };
            if (!valid) throw new Rejected("invalid", "payload_bytes");
        }
        var matrix = StudyMatrix.codecs(codecs, sizes, request.path("repetitions").asInt(),
                Long.parseUnsignedLong(request.path("order_seed").asText()), settings.path("quotas").path("max_runs").asInt(),
                Math.min(environment.space(), StudyQuota.OWNER.bytes()));
        var plan = json.createObjectNode().put("schema_version", 1).put("scheduler_version", 1);
        plan.set("parameters", request);
        plan.set("settings", settings);
        plan.set("order", json.valueToTree(matrix.order()));
        List<Unit> units = new ArrayList<>();
        var inputs = json.createArrayNode();
        for (var variant : matrix.variants()) {
            var doc = unit(request, settings, variant);
            units.add(new Unit(doc.path("runs").path(0).path("variant_id").asText(), doc.toString(), doc.path("plan").toString()));
            inputs.add(doc.path("inputs_sha256"));
        }
        var digest = Contract.digest(plan);
        ObjectNode proof = json.valueToTree(environment.codec(codecs));
        proof.put("plan_sha256", digest).put("profile_sha256", Contract.digest(settings))
                .put("inputs_sha256", Contract.digest(inputs)).put("order_sha256", Contract.digest(plan.path("order")))
                .put("scheduler_version", "1").put("generator_version", "1");
        return new Preview(Level.CODEC, new String(Contract.canonical(request), StandardCharsets.UTF_8), plan.toString(),
                digest, matrix, List.copyOf(units), proof.toString(), Contract.digest(proof));
    }
}
