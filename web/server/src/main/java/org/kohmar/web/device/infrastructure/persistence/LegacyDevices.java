package org.kohmar.web.device.infrastructure.persistence;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import org.kohmar.web.shared.application.LegacyRecords;
import org.kohmar.web.shared.domain.Identifiers;
import org.kohmar.web.shared.infrastructure.persistence.LegacyDocument;
import org.springframework.stereotype.Component;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

@Component
class LegacyDevices implements LegacyRecords {
    private final ObjectMapper mapper;
    private final DeviceRepository repository;

    LegacyDevices(ObjectMapper mapper, DeviceRepository repository) {
        this.mapper = mapper;
        this.repository = repository;
    }

    @Override
    public int importFrom(Path data) throws IOException {
        var directory = data.resolve("devices");
        if (!Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS)) return 0;
        int count = 0;
        try (var files = Files.list(directory)) {
            for (Path file : files.filter(path -> Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)).toList()) {
                String name = file.getFileName().toString();
                if (!name.endsWith(".json")) continue;
                String id = name.substring(0, name.length() - 5);
                if (!Identifiers.identifier(id)) throw new IOException("Invalid previous device file: " + name);
                ObjectNode device = LegacyDocument.read(mapper, file);
                // In the file-backed server a command could be recorded before the device first connected.
                if (device.has("device_id") && !id.equals(device.path("device_id").asText())) {
                    throw new IOException("Device identifier differs from the previous file name: " + name);
                }
                count += repository.insertIfAbsent(id, device.toString());
            }
        }
        return count;
    }
}
