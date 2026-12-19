package org.kohmar.web.experiment.application;

import java.io.IOException;
import org.kohmar.web.experiment.domain.ExperimentOptions;
import org.kohmar.web.experiment.domain.JobKey;

public interface JobExecution {
    void recover() throws IOException;
    void schedule(JobKey key, ExperimentOptions options);
    void cancel(JobKey key);
    boolean active(JobKey key);
}
