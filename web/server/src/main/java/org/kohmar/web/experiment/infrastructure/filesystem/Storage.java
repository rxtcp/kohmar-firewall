package org.kohmar.web.experiment.infrastructure.filesystem;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

public final class Storage {
    private Storage() {}

    public static void write(ObjectMapper mapper, Path file, JsonNode value) throws IOException {
        Path temporary = Files.createTempFile(file.getParent(), ".state-", ".tmp");
        try {
            mapper.writeValue(temporary.toFile(), value);
            try (FileChannel contents = FileChannel.open(temporary, StandardOpenOption.WRITE)) {
                contents.force(true);
            }
            Files.move(temporary, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            try (FileChannel parent = FileChannel.open(file.getParent(), StandardOpenOption.READ)) {
                parent.force(true);
            }
        } finally {
            Files.deleteIfExists(temporary);
        }
    }
}
