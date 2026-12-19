package org.kohmar.web.experiment.infrastructure.filesystem;

import java.io.BufferedReader;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Map;
import java.util.Optional;
import org.kohmar.web.experiment.application.ReportReader;
import org.springframework.stereotype.Component;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

@Component
final class ReportRows implements ReportReader {
    private static final int LINE_LIMIT = 1024 * 1024;

    private final ObjectMapper mapper;

    ReportRows(ObjectMapper mapper) {
        this.mapper = mapper;
    }

    @Override
    public Page rows(Path path, long offset, int limit, Map<String, String> filters) throws IOException {
        var rows = new ArrayList<Row>();
        long position = 0;
        int skipped = 0;
        boolean more = false;
        try (var reader = Files.newBufferedReader(path)) {
            for (var next = readLine(reader); next.isPresent(); next = readLine(reader)) {
                String line = next.orElseThrow();
                if (position++ < offset) continue;
                try {
                    // The live report may be embedded in the VM serial console log.
                    JsonNode observation = line.stripLeading().startsWith("{") ? mapper.readTree(line) : null;
                    if (observation == null || !observation.isObject()) {
                        ++skipped;
                        continue;
                    }
                    boolean matches = filters.entrySet().stream()
                            .allMatch(filter -> observation.path(filter.getKey()).asText().equals(filter.getValue()));
                    if (matches) {
                        if (rows.size() == limit) {
                            more = true;
                            --position;
                            break;
                        }
                        rows.add(new Row(position, mapper.convertValue(observation, new TypeReference<>() {})));
                    }
                } catch (tools.jackson.core.JacksonException malformed) {
                    ++skipped;
                }
            }
        }
        return new Page(rows, position, more, skipped);
    }

    private static Optional<String> readLine(BufferedReader reader) throws IOException {
        StringBuilder text = new StringBuilder(256);
        for (int current; (current = reader.read()) != -1;) {
            if (current == '\n') return Optional.of(text.length() <= LINE_LIMIT ? text.toString() : "");
            if (text.length() <= LINE_LIMIT) text.append((char) current);
        }
        if (text.isEmpty()) return Optional.empty();
        return Optional.of(text.length() <= LINE_LIMIT ? text.toString() : "");
    }
}
