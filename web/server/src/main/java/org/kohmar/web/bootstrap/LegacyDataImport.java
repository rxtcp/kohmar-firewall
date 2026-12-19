package org.kohmar.web.bootstrap;

import java.nio.file.Path;
import org.kohmar.web.shared.application.ImportService;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.sql.init.dependency.DependsOnDatabaseInitialization;
import org.springframework.stereotype.Component;

@Component
@DependsOnDatabaseInitialization
class LegacyDataImport {
    LegacyDataImport(ImportService imports, @Value("${kohmar.data}") Path directory) {
        int count = imports.importPreviousInstallation(directory);
        if (count > 0) LoggerFactory.getLogger(LegacyDataImport.class).atInfo()
                .addKeyValue("records.count", count).log("Imported previous web data");
    }
}
