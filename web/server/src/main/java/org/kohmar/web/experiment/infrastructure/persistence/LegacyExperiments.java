package org.kohmar.web.experiment.infrastructure.persistence;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Instant;
import java.util.UUID;
import org.kohmar.web.shared.application.LegacyRecords;
import org.kohmar.web.shared.domain.Identifiers;
import org.kohmar.web.shared.infrastructure.persistence.LegacyDocument;
import org.springframework.stereotype.Component;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

@Component
class LegacyExperiments implements LegacyRecords {
    private final ObjectMapper mapper;
    private final ExperimentRepository repository;

    LegacyExperiments(ObjectMapper mapper, ExperimentRepository repository) {
        this.mapper = mapper;
        this.repository = repository;
    }

    @Override
    public int importFrom(Path data) throws IOException {
        var directory = data.resolve("experiments");
        if (!Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS)) return 0;
        int count = 0;
        try (var files = Files.find(directory, 3, (path, attrs) -> attrs.isRegularFile()
                && directory.relativize(path).getNameCount() == 3 && path.getFileName().toString().equals("job.json"))) {
            for (Path file : files.toList()) {
                Path relative = directory.relativize(file);
                String owner = relative.getName(0).toString();
                String id = relative.getName(1).toString();
                ObjectNode job = LegacyDocument.read(mapper, file);
                if (!Identifiers.identifier(owner) || !Identifiers.uuid(id) || !id.equals(job.path("id").asText())) {
                    throw new IOException("Invalid previous experiment location: " + relative);
                }
                count += repository.insertJob(owner, UUID.fromString(id),
                        Instant.parse(job.path("created_at").asText()), job.toString());
            }
        }
        return count;
    }
}
