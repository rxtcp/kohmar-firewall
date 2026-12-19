package org.kohmar.web.shared.infrastructure.persistence;

import java.io.IOException;
import java.nio.file.Path;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

public final class LegacyDocument {
    private LegacyDocument() {}

    public static ObjectNode read(ObjectMapper mapper, Path file) throws IOException {
        if (mapper.readTree(file.toFile()) instanceof ObjectNode document) return document;
        throw new IOException("Previous metadata must be a JSON object: " + file);
    }
}
