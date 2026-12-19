package org.kohmar.web.experiment.infrastructure.persistence;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.kohmar.web.experiment.domain.Experiment;
import org.kohmar.web.experiment.domain.ExperimentStore;
import org.kohmar.web.experiment.domain.JobKey;
import org.springframework.stereotype.Repository;
import tools.jackson.databind.ObjectMapper;

@Repository
class JdbcExperimentStore implements ExperimentStore {
    private final ObjectMapper mapper;
    private final ExperimentRepository repository;

    JdbcExperimentStore(ObjectMapper mapper, ExperimentRepository repository) {
        this.mapper = mapper;
        this.repository = repository;
    }

    @Override
    public Optional<Experiment> find(JobKey key) {
        return repository.findJob(key.owner(), key.id().value()).map(this::document);
    }

    @Override
    public List<Experiment> list(String owner) {
        return repository.listJobs(owner).stream().map(this::document).toList();
    }

    @Override
    public long count(String owner) {
        return repository.countJobs(owner);
    }

    @Override
    public void create(String owner, Experiment job) {
        check(repository.insertJob(owner, job.id().value(), Instant.parse(job.createdAt()), mapper.writeValueAsString(job)));
    }

    @Override
    public Experiment lock(JobKey key) {
        return repository.lockJob(key.owner(), key.id().value()).map(this::document).orElseThrow();
    }

    @Override
    public void save(String owner, Experiment job) {
        check(repository.updateJob(owner, job.id().value(), mapper.writeValueAsString(job)));
    }

    @Override
    public void delete(JobKey key) {
        check(repository.deleteJob(key.owner(), key.id().value()));
    }

    @Override
    public void interruptActiveJobs(Instant now) {
        repository.interruptActiveJobs(now.toString());
    }

    private static void check(int rows) {
        if (rows != 1) throw new IllegalStateException("Expected one experiment row to change");
    }

    private Experiment document(String json) {
        return mapper.readValue(json, Experiment.class);
    }
}
