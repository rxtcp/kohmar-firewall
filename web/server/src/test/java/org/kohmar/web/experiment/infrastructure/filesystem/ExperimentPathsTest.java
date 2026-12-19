package org.kohmar.web.experiment.infrastructure.filesystem;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.kohmar.web.shared.domain.Rejection;
import tools.jackson.databind.ObjectMapper;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ExperimentPathsTest {
    @TempDir Path root;

    @Test
    void rejectsAbsoluteParentAndSymlinkPaths() throws Exception {
        Path area = Files.createDirectory(root.resolve("job"));
        Files.createSymbolicLink(area.resolve("escape"), root);
        for (String invalid : new String[]{"/etc/passwd", "../input", "results/../../input", "escape/input"}) {
            assertThrows(Rejection.class, () -> ExperimentPaths.within(area, invalid), invalid);
        }
        assertEquals(area.resolve("results/run.json"), ExperimentPaths.within(area, "results/run.json"));
    }

    @Test
    void reportPagingPreservesNanosecondsAndOrderAcrossDamage() throws Exception {
        Path report = root.resolve("scores.jsonl");
        Files.writeString(report, """
                VM capture log
                {"detector":"pst","timestamp_ns":"1700000000123456789","observation_id":4}
                {"detector":"pst","timestamp_ns":"1700000000123456789","observation_id":8}
                {"detector":"som","closed_ns":"1700000000123456789","observation_id":9}
                {"partial":
                """);
        var mapper = new ObjectMapper();
        var reader = new ReportRows(mapper);
        var first = reader.rows(report, 0, 1, Map.of("detector", "pst"));
        assertTrue(first.more());
        assertEquals("1700000000123456789", first.rows().getFirst().value().get("timestamp_ns"));
        assertEquals(4, first.rows().getFirst().value().get("observation_id"));
        var next = reader.rows(report, first.next(), 1, Map.of("detector", "pst"));
        assertEquals(8, next.rows().getFirst().value().get("observation_id"));
        assertEquals(1, next.skipped());
    }
}
