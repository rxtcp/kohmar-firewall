package org.kohmar.web.experiment.application;

import java.util.List;
import java.util.Optional;
import org.kohmar.web.experiment.domain.Experiment;
import org.kohmar.web.experiment.domain.JobKey;
import org.kohmar.web.experiment.domain.JobStatus;

public interface ExperimentMetadata {
    Optional<Experiment> find(JobKey key);
    List<Experiment> list(String owner);
    long count(String owner);
    void create(String owner, Experiment job);
    void update(JobKey key, JobStatus next, String detail);
    void delete(JobKey key);
    void interruptActiveJobs();
}
