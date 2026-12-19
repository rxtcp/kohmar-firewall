package org.kohmar.web.experiment.application;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.kohmar.web.experiment.domain.Experiment;
import org.kohmar.web.experiment.domain.ExperimentStore;
import org.kohmar.web.experiment.domain.JobKey;
import org.kohmar.web.experiment.domain.JobStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
class DefaultExperimentMetadata implements ExperimentMetadata {
    private final ExperimentStore store;

    DefaultExperimentMetadata(ExperimentStore store) {
        this.store = store;
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<Experiment> find(JobKey key) {
        return store.find(key);
    }

    @Override
    @Transactional(readOnly = true)
    public List<Experiment> list(String owner) {
        return store.list(owner);
    }

    @Override
    @Transactional(readOnly = true)
    public long count(String owner) {
        return store.count(owner);
    }

    @Override
    @Transactional
    public void create(String owner, Experiment job) {
        store.create(owner, job);
    }

    @Override
    @Transactional
    public void update(JobKey key, JobStatus next, String detail) {
        var current = store.lock(key);
        var changed = current.transition(next, detail, Instant.now());
        if (changed != current) store.save(key.owner(), changed);
    }

    @Override
    @Transactional
    public void delete(JobKey key) {
        store.delete(key);
    }

    @Override
    @Transactional
    public void interruptActiveJobs() {
        store.interruptActiveJobs(Instant.now());
    }
}
