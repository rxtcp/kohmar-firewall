package org.kohmar.web.experiment.application;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.kohmar.web.experiment.domain.Experiment;
import org.kohmar.web.experiment.domain.ExperimentOptions;
import org.kohmar.web.experiment.domain.JobKey;

public interface ExperimentOperations {
    @FunctionalInterface
    interface Source {
        InputStream open() throws IOException;
    }
    record Upload(String path, long size, Source source) {}
    record Artifact(String path, long size) {}
    record Details(Experiment job, List<Artifact> artifacts, List<Map<String, Object>> batch) {}

    Experiment submit(String owner, ExperimentOptions options, List<Upload> files) throws IOException;
    Experiment retry(JobKey key) throws IOException;
    List<Experiment> list(String owner);
    Details view(JobKey key) throws IOException;
    Details cancel(JobKey key) throws IOException;
    void delete(JobKey key) throws IOException;
    Path artifact(JobKey key, String path);
}
