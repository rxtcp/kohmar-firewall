package org.kohmar.web.experiment.infrastructure.process;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.kohmar.web.experiment.domain.ExperimentOptions;
import tools.jackson.databind.ObjectMapper;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ExperimentRunnerTest {
    @TempDir Path job;

    @Test
    void cancellingAJobStopsTheToolAndItsChildWhileKeepingDiagnostics() throws Exception {
        Path files = Files.createDirectory(job.resolve("files"));
        Files.writeString(files.resolve("test.pcap"), "");
        for (String file : List.of("ads.settings", "flow.samples", "http.samples", "https.samples", "ftp.samples",
                "ssh.samples", "telnet.samples", "common.samples")) {
            Files.writeString(files.resolve(file), "fixture");
        }
        Path tool = job.resolve("fixture-tool");
        Files.writeString(tool, """
                #!/bin/sh
                trap 'wait; exit 0' TERM
                sleep 60 &
                echo "$!" > child.pid
                wait
                """);
        assertTrue(tool.toFile().setExecutable(true));
        var mapper = new ObjectMapper();
        var runner = new ExperimentRunner(mapper, tool.toString(), files.toString(), "");
        var options = java.util.Map.<String, Object>of("mode", "score", "input", "test.pcap");
        var cancel = new AtomicBoolean(false);
        try (var executor = Executors.newSingleThreadExecutor()) {
            var finished = executor.submit(() -> assertThrows(InterruptedException.class,
                    () -> runner.run(job, new ExperimentOptions(options), cancel)));
            try {
                var deadline = Instant.now().plus(Duration.ofSeconds(5));
                while (!Files.isRegularFile(job.resolve("child.pid")) && deadline.isAfter(Instant.now()))
                    Thread.sleep(25);
                long child = Long.parseLong(Files.readString(job.resolve("child.pid")).strip());
                cancel.set(true);
                finished.get(8, TimeUnit.SECONDS);
                assertFalse(ProcessHandle.of(child).map(ProcessHandle::isAlive).orElse(false));
                assertTrue(Files.isRegularFile(files.resolve("process.log")));
            } finally {
                cancel.set(true);
            }
        }
    }
}
