package org.kohmar.web.shared.application;

import java.io.IOException;
import java.nio.file.Path;

public interface LegacyRecords {
    int importFrom(Path directory) throws IOException;
}
