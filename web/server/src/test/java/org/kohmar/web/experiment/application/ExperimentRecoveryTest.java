package org.kohmar.web.experiment.application;

import java.io.ByteArrayInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.kohmar.web.PostgresTest;
import org.kohmar.web.experiment.domain.ExperimentId;
import org.kohmar.web.experiment.domain.ExperimentOptions;
import org.kohmar.web.experiment.domain.JobKey;
import org.kohmar.web.experiment.domain.JobStatus;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;

class ExperimentRecoveryTest extends PostgresTest {
    @Autowired ExperimentOperations jobs;
    @Autowired ExperimentFiles files;
    @Autowired JobExecution execution;
    @Autowired ExperimentMetadata metadata;
    @Autowired JdbcTemplate jdbc;
    private static JobKey key(String owner, String id) {
        return new JobKey(owner, new ExperimentId(UUID.fromString(id)));
    }

    @Value("${kohmar.data}") Path data;

    private String submit(String owner, String mode) throws Exception {
        return jobs.submit(owner, new ExperimentOptions(Map.of("mode", mode)), List.of(new ExperimentOperations.Upload(
                "sample.pcap", 1, () -> new ByteArrayInputStream(new byte[]{1})))).id().toString();
    }

    @Test
    void failedInsertReleasesFiles() throws Exception {
        jdbc.execute("ALTER TABLE experiment_job ADD CONSTRAINT refuse_insert CHECK (owner <> 'refused')");
        try {
            assertThatThrownBy(() -> submit("refused", "import")).isInstanceOf(DataAccessException.class);
            assertThat(jobs.list("refused")).isEmpty();
            assertThat(data.resolve("experiments/refused")).isEmptyDirectory();
        } finally {
            jdbc.execute("ALTER TABLE experiment_job DROP CONSTRAINT refuse_insert");
        }
    }

    @Test
    void restartPublishesCommittedUploadsAndDiscardsOnlyAbortedStaging() throws Exception {
        var user = data.resolve("experiments/staged");
        var id = submit("staged", "import");
        Files.move(user.resolve(id), user.resolve(".creating-" + id));
        Path aborted = Files.createDirectory(user.resolve(".creating-" + UUID.randomUUID()));
        Path unrelated = Files.createDirectory(user.resolve(UUID.randomUUID().toString()));
        new Experiments(files, metadata, execution);
        assertThat(user.resolve(id).resolve("files/sample.pcap")).exists();
        assertThat(aborted).doesNotExist();
        assertThat(unrelated).exists();
    }

    @Test
    void retriesTerminalWriteAfterPostgresRecoversWithoutRerunning() throws Exception {
        jdbc.execute("""
                ALTER TABLE experiment_job ADD CONSTRAINT refuse_failed
                CHECK (owner <> 'transient' OR document->>'status' <> 'failed')
                """);
        String id;
        try {
            id = submit("transient", "score");
            var outcome = data.resolve("experiments/transient").resolve(id).resolve(".outcome.json");
            await().atMost(Duration.ofSeconds(5)).until(() -> Files.exists(outcome));
            assertThat(jobs.cancel(key("transient", id)).job().status()).isNotEqualTo(JobStatus.CANCELLING);
        } finally {
            jdbc.execute("ALTER TABLE experiment_job DROP CONSTRAINT refuse_failed");
        }
        await().atMost(Duration.ofSeconds(10)).untilAsserted(() ->
                assertThat(jobs.view(key("transient", id)).job().status()).isEqualTo(JobStatus.FAILED));
    }

    @Test
    void restartRestoresDurableResultBeforeInterruptingActiveJobs() throws Exception {
        String id = submit("restore", "import");
        jdbc.update("UPDATE experiment_job SET document = CAST(CAST(document AS jsonb) || "
                + "'{\"status\":\"running\"}'::jsonb AS json) WHERE owner = ?", "restore");
        Path outcome = data.resolve("experiments/restore").resolve(id).resolve(".outcome.json");
        Files.writeString(outcome, """
                {"status":"complete","detail":"Metrics computed"}
                """);
        new Experiments(files, metadata, execution);
        var job = jobs.view(key("restore", id)).job();
        assertThat(job.status()).isEqualTo(JobStatus.COMPLETE);
        assertThat(job.detail()).isEqualTo("Metrics computed");
        assertThat(outcome).doesNotExist();
    }

    @Test
    void failedRetryInsertDoesNotRemoveOriginalOrLeaveLinks() throws Exception {
        String id = submit("continued", "score");
        var key = key("continued", id);
        await().atMost(Duration.ofSeconds(10)).until(() -> !execution.active(key));
        jdbc.execute("""
                ALTER TABLE experiment_job ADD CONSTRAINT refuse_retry
                CHECK (owner <> 'continued' OR document->>'continued_from' IS NULL)
                """);
        try {
            assertThatThrownBy(() -> jobs.retry(key)).isInstanceOf(DataAccessException.class);
            try (var paths = Files.list(data.resolve("experiments/continued"))) {
                assertThat(paths.map(path -> path.getFileName().toString())).containsExactly(id);
            }
            assertThat(jobs.artifact(key, "sample.pcap")).hasBinaryContent(new byte[]{1});
        } finally {
            jdbc.execute("ALTER TABLE experiment_job DROP CONSTRAINT refuse_retry");
        }
    }
}
