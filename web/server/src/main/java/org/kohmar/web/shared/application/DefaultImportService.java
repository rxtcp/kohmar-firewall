package org.kohmar.web.shared.application;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Path;
import java.util.List;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
class DefaultImportService implements ImportService {
    private final ImportLedger ledger;
    private final List<LegacyRecords> sources;

    DefaultImportService(ImportLedger ledger, List<LegacyRecords> sources) {
        this.ledger = ledger;
        this.sources = sources;
    }

    @Override
    @Transactional
    public int importPreviousInstallation(Path directory) {
        if (ledger.startOnce("web-json-v1") == 0) return 0;
        int count = 0;
        try {
            for (var source : sources) count += source.importFrom(directory);
        } catch (IOException failure) {
            throw new UncheckedIOException("Cannot import the previous web data", failure);
        }
        return count;
    }
}
