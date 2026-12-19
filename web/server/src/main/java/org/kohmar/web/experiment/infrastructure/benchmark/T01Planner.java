package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Objects;
import java.util.UUID;
import org.kohmar.web.experiment.application.StudyPlanner;
import org.kohmar.web.experiment.domain.ExperimentId;
import org.kohmar.web.experiment.domain.Study.AttemptId;
import org.kohmar.web.experiment.domain.Study.Plan;
import org.kohmar.web.experiment.domain.Study.Preview;
import org.kohmar.web.experiment.domain.Study.Rejected;
import org.kohmar.web.experiment.domain.Study.Run;
import org.kohmar.web.experiment.domain.Study.RunId;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
class T01Planner implements StudyPlanner {
    private final Path directory;

    T01Planner(@Value("${kohmar.interaction.root:../..}") String root) {
        directory = Path.of(root).resolve("contracts/benchmark/v1");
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

    @Override public Preview preview(byte[] bytes) {
        if (bytes.length > 65536) throw new Rejected("size", "request");
        var contract = new Contract(resource("schema"));
        try {
            var request = contract.read("request", bytes);
            var plan = contract.resolve(request, contract.read("profile", resource("profile")));
            var timing = request.path("timing");
            long seconds = timing.path("warmup_s").asLong() + timing.path("measure_s").asLong()
                    + timing.path("drain_s").asLong() + timing.path("cooldown_s").asLong();
            var load = request.path("workload");
            long messages = load.path("rate_per_second").path(0).asLong() * timing.path("measure_s").asLong();
            int size = load.path("payload_bytes").path(0).asInt();
            int runs = request.path("repetitions").asInt();
            // The profile reserves one full batch even when current arrivals are sparse.
            if (size > 7600 || messages * (size * 2L + 2048) > 64L << 20)
                throw new Rejected("quota", "workload");
            if (seconds > 80) throw new Rejected("quota", "timing");
            Inputs.message(Long.parseUnsignedLong(load.path("seed").asText()), 0, 0, load.path("corpus").asText(), size);
            long reservation = runs * ((2L << 20) + messages * 4096);
            return new Preview(new String(Contract.canonical(request), StandardCharsets.UTF_8),
                    plan.toString(), Contract.digest(plan), runs, seconds * runs, reservation);
        } catch (IllegalArgumentException error) {
            String cause = Objects.toString(error.getMessage(), "");
            if (cause.endsWith(" /stand_profile")) throw new Rejected("forbidden", "stand_profile");
            String field = cause.contains(" /") ? cause.substring(cause.indexOf('/') + 1) : "workload";
            if (!field.matches("[a-z_0-9/]{1,80}") || cause.startsWith("unknown")) field = "request";
            throw new Rejected(cause.startsWith("capacity") ? "quota" : "invalid", field);
        }
    }

    @Override public Plan freeze(ExperimentId id, Preview preview) {
        var contract = new Contract(resource("schema"));
        try {
            var request = contract.read("request", preview.request().getBytes(StandardCharsets.UTF_8));
            var manifest = contract.create(request, contract.read("profile", resource("profile"))).put("study_id", id.toString());
            if (!preview.hash().equals(manifest.path("plan_sha256").asText()))
                throw new Rejected("conflict", "plan_sha256");
            var runs = new ArrayList<Run>();
            for (var run : manifest.path("runs")) {
                runs.add(new Run(new RunId(UUID.fromString(run.path("run_id").asText())),
                        new AttemptId(UUID.fromString(run.path("attempt_id").asText())),
                        run.path("variant_id").asText(), run.path("repeat_index").asInt()));
            }
            return new Plan(manifest.toString(), preview.normalized(), runs);
        } catch (IllegalArgumentException invalid) {
            throw new Rejected("invalid", "workload");
        }
    }
}
