package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Objects;
import org.jspecify.annotations.Nullable;
import org.kohmar.web.experiment.application.StudyPlanner;
import org.kohmar.web.experiment.domain.ExperimentId;
import org.kohmar.web.experiment.domain.Study.Origin;
import org.kohmar.web.experiment.domain.Study.Plan;
import org.kohmar.web.experiment.domain.Study.Preview;
import org.kohmar.web.experiment.domain.Study.Rejected;
import org.kohmar.web.experiment.infrastructure.filesystem.StudyEnvironment;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;

@Component
class LocalPlanner implements StudyPlanner {
    private final Path directory;
    private final ObjectMapper json;
    private final T01Planner transport;
    private final CodecPlanner codecs;

    LocalPlanner(@Value("${kohmar.interaction.root:../..}") String root, StudyEnvironment environment, ObjectMapper json) {
        directory = Path.of(root).resolve("contracts/benchmark/v1");
        this.json = json;
        transport = new T01Planner(environment, json);
        codecs = new CodecPlanner(environment, json);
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

    @Override public String codecExample() {
        return new String(resource("codec/request"), StandardCharsets.UTF_8);
    }

    @Override public String scenarioCatalog() {
        return new String(resource("scenarios"), StandardCharsets.UTF_8);
    }

    @Override public Preview preview(byte[] bytes) {
        if (bytes.length > 65536) throw new Rejected("size", "request");
        try {
            var input = json.readTree(bytes);
            if (input != null && input.path("level").asText().equals("codec")) {
                var contract = new Contract(resource("codec/schema"));
                return codecs.resolve(contract.read("request", bytes), json.readTree(resource("codec/profile")));
            }
            var contract = new Contract(resource("schema"));
            var request = contract.read("request", bytes);
            var catalog = request.has("scenario") ? json.readTree(resource("scenarios")) : json.createObjectNode();
            return transport.resolve(contract, request, contract.read("profile", resource("profile")), catalog);
        } catch (JacksonException invalid) {
            throw new Rejected("invalid", "request");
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
