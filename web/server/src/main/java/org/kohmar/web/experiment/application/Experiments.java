package org.kohmar.web.experiment.application;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import org.kohmar.web.experiment.application.ExperimentFiles.Stage;
import org.kohmar.web.experiment.domain.Experiment;
import org.kohmar.web.experiment.domain.ExperimentId;
import org.kohmar.web.experiment.domain.ExperimentOptions;
import org.kohmar.web.experiment.domain.JobKey;
import org.kohmar.web.experiment.domain.JobStatus;
import org.kohmar.web.shared.domain.Rejection;
import org.springframework.context.annotation.DependsOn;
import org.springframework.stereotype.Service;

@Service
@DependsOn("legacyDataImport")
class Experiments implements ExperimentOperations {
    private static final int MAX_JOBS_PER_USER = 32;
    private final ExperimentFiles files;
    private final ExperimentMetadata metadata;
    private final JobExecution execution;

    Experiments(ExperimentFiles files, ExperimentMetadata metadata, JobExecution execution) throws IOException {
        this.files = files;
        this.metadata = metadata;
        this.execution = execution;
        for (var stage : files.staged()) files.resolve(stage, metadata.find(stage.key()).isPresent());
        execution.recover();
    }

    @Override
    public synchronized Experiment submit(String owner, ExperimentOptions options, List<Upload> uploads)
            throws IOException {
        Experiment.validate(options, uploads.size(), uploads.stream().mapToLong(Upload::size).sum());
        requireCapacity(owner);
        Instant now = Instant.now();
        var key = new JobKey(owner, ExperimentId.generate(now));
        var inputs = files.upload(key, options.importing(), uploads);
        return publish(key, Experiment.create(key.id(), now, options, inputs, null));
    }

    private void requireCapacity(String owner) {
        if (metadata.count(owner) >= MAX_JOBS_PER_USER)
            throw new Rejection(Rejection.Reason.CONFLICT, "Experiment storage limit reached");
    }

    @Override
    public synchronized Experiment retry(JobKey previous) throws IOException {
        var source = job(previous);
        requireIdle(previous);
        source.requireResumable();
        requireCapacity(previous.owner());
        Instant now = Instant.now();
        var key = new JobKey(previous.owner(), ExperimentId.generate(now));
        var options = files.resume(previous, key, source);
        return publish(key, Experiment.create(key.id(), now, options, source.inputs(), previous.id()));
    }

    private Experiment publish(JobKey key, Experiment job) throws IOException {
        var stage = new Stage(key, false);
        try {
            metadata.create(key.owner(), job);
        } catch (RuntimeException failure) {
            if (!recover(stage, failure)) throw failure;
            return start(key, job);
        }
        files.resolve(stage, true);
        return start(key, job);
    }

    private Experiment start(JobKey key, Experiment job) {
        if (job.status() == JobStatus.QUEUED) execution.schedule(key, job.options());
        return job;
    }

    // A lost connection can hide a successful commit. Never discard files on an inconclusive lookup.
    private boolean recover(Stage stage, RuntimeException failure) {
        try {
            boolean exists = metadata.find(stage.key()).isPresent();
            files.resolve(stage, exists);
            return exists;
        } catch (IOException | RuntimeException recovery) {
            failure.addSuppressed(recovery);
            throw failure;
        }
    }

    @Override
    public List<Experiment> list(String owner) {
        return metadata.list(owner);
    }

    @Override
    public synchronized Details view(JobKey key) throws IOException {
        return files.details(key, job(key));
    }

    @Override
    public synchronized Details cancel(JobKey key) throws IOException {
        job(key);
        execution.cancel(key);
        return view(key);
    }

    @Override
    public synchronized void delete(JobKey key) throws IOException {
        job(key);
        requireIdle(key);
        var stage = new Stage(key, true);
        files.stageDelete(key);
        try {
            metadata.delete(key);
        } catch (RuntimeException failure) {
            if (recover(stage, failure)) throw failure;
            return;
        }
        files.resolve(stage, false);
    }

    private void requireIdle(JobKey key) {
        if (execution.active(key)) throw new Rejection(Rejection.Reason.CONFLICT, "Experiment is active");
    }

    @Override
    public Path artifact(JobKey key, String path) {
        job(key);
        return files.artifact(key, path);
    }

    private Experiment job(JobKey key) {
        return metadata.find(key).orElseThrow(() -> new Rejection(Rejection.Reason.UNAVAILABLE, "Experiment unavailable"));
    }
}
