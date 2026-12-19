package org.kohmar.web.shared.application;

import java.nio.file.Path;

public interface ImportService {
    int importPreviousInstallation(Path directory);
}
