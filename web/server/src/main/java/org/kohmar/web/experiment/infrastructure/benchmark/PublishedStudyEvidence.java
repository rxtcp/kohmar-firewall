package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.IOException;
import java.util.UUID;
import org.kohmar.web.experiment.application.StudyFiles;
import org.kohmar.web.experiment.domain.Study.Artifact;
import org.kohmar.web.experiment.domain.Study.AttemptId;
import org.kohmar.web.experiment.domain.Study.FileId;
import org.kohmar.web.experiment.domain.Study.Rejected;
import org.springframework.stereotype.Component;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

@Component
public class PublishedStudyEvidence {
    private final StudyFiles files;
    private final ObjectMapper json;

    PublishedStudyEvidence(StudyFiles files, ObjectMapper json) {
        this.files = files;
        this.json = json;
    }

    public Artifact artifact(JsonNode attempt, String name) {
        var entry = attempt.path("files").valueStream().filter(item -> item.path("name").asText().equals(name))
                .findFirst().orElseThrow(Rejected::missing);
        if (!entry.path("state").asText().equals("published")) throw new Rejected("integrity", "artifact");
        return new Artifact(new FileId(UUID.fromString(entry.path("id").asText())),
                new AttemptId(UUID.fromString(attempt.path("id").asText())), name,
                entry.path("size_bytes").asLong(-1), entry.path("sha256").asText(), "published");
    }

    byte[] verified(Artifact artifact, long maxBytes) {
        if (artifact.size() < 0 || artifact.size() > maxBytes) throw new Rejected("size", "artifact");
        try {
            return files.read(artifact);
        } catch (IOException failure) {
            throw new Rejected("integrity", "artifact");
        }
    }

    public JsonNode document(JsonNode attempt, String name, long maxBytes) {
        try {
            var value = json.readTree(verified(artifact(attempt, name), maxBytes));
            if (!value.isObject()) throw new Rejected("integrity", "artifact");
            return value;
        } catch (JacksonException invalid) {
            throw new Rejected("integrity", "artifact");
        }
    }
}
