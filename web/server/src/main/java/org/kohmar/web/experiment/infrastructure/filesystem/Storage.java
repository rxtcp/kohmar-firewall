package org.kohmar.web.experiment.infrastructure.filesystem;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

public final class Storage {
    private Storage() {}

    static void copyExactly(InputStream input, OutputStream output, long size) throws IOException {
        byte[] buffer = new byte[65536];
        for (long remaining = size; remaining > 0;) {
            int count = input.read(buffer, 0, (int) Math.min(buffer.length, remaining));
            if (count < 0) throw new IOException("truncated_file");
            output.write(buffer, 0, count);
            remaining -= count;
        }
        if (input.read() != -1) throw new IOException("file_size");
    }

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
