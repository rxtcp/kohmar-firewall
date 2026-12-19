package org.kohmar.web.experiment.application;

import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.kohmar.web.experiment.domain.Experiment;
import org.kohmar.web.experiment.domain.ExperimentOptions;
import org.kohmar.web.experiment.domain.JobKey;
import org.kohmar.web.experiment.domain.JobStatus;

public interface ExperimentFiles {
    record Stage(JobKey key, boolean deleting) {}
    record Outcome(JobStatus status, String detail) {
        public Outcome {
            if (status.active()) throw new IllegalArgumentException("Expected a final experiment status");
        }
    }

    List<Experiment.Input> upload(JobKey key, boolean importing, List<ExperimentOperations.Upload> uploads) throws IOException;
    ExperimentOptions resume(JobKey previous, JobKey next, Experiment job) throws IOException;
    List<Stage> staged() throws IOException;
    void stageDelete(JobKey key) throws IOException;
    void resolve(Stage stage, boolean exists) throws IOException;
    Map<JobKey, Outcome> outcomes() throws IOException;
    void journal(JobKey key, Outcome outcome) throws IOException;
    void clearOutcome(JobKey key) throws IOException;
    ExperimentOperations.Details details(JobKey key, Experiment job) throws IOException;
    Path directory(JobKey key);
    Path artifact(JobKey key, String path);
}
