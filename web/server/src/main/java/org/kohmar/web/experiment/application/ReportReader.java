package org.kohmar.web.experiment.application;

import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

public interface ReportReader {
    record Row(long line, Map<String, Object> value) {}
    record Page(List<Row> rows, long next, boolean more, int skipped) {}

    Page rows(Path path, long offset, int limit, Map<String, String> filters) throws IOException;
}
