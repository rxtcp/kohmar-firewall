package org.kohmar.web.experiment.domain;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

public interface ExperimentStore {
    Optional<Experiment> find(JobKey key);
    List<Experiment> list(String owner);
    long count(String owner);
    void create(String owner, Experiment job);
    Experiment lock(JobKey key);
    void save(String owner, Experiment job);
    void delete(JobKey key);
    void interruptActiveJobs(Instant now);
}
