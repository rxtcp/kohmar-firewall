package org.kohmar.web.experiment.infrastructure.filesystem;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.assertj.core.api.Assertions.assertThat;

class ArchiveZipTest {
    @Test
    void roundTripsTheEntryCountOfTwoThousandCompletedRuns(@TempDir Path temporary) throws IOException {
        var archive = temporary.resolve("matrix.zip");
        var target = Files.createDirectory(temporary.resolve("unpacked"));
        var payload = new byte[] {1};
        String last = "";
        try (var writer = new ArchiveZip.Writer(archive)) {
            for (int run = 0; run < 2_000; run++) {
                String prefix = "runs/" + new UUID(0, run) + "/" + new UUID(1, run) + "/observations/measurements/";
                for (int file = 0; file < 18; file++) {
                    last = prefix + "long-artifact-name-used-to-measure-the-checksum-index-size-" + file + ".jsonl";
                    writer.entry(last, payload);
                }
            }
            writer.finish();
        }
        var checksums = ArchiveZip.unpack(archive, target);
        assertThat(checksums).hasSize(36_000).containsKey(last);
        assertThat(Files.size(target.resolve("checksums.sha256"))).isGreaterThan(8L << 20);
        assertThat(Files.readAllBytes(target.resolve(last))).containsExactly(payload);
    }
}
