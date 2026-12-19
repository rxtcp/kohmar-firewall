package org.kohmar.web.experiment.domain;

import java.time.Instant;
import java.util.List;
import org.jspecify.annotations.Nullable;
import org.kohmar.web.shared.domain.Rejection;

public record Experiment(ExperimentId id, JobStatus status, String createdAt, ExperimentOptions options,
                         List<Input> inputs, @Nullable ExperimentId continuedFrom, @Nullable String detail,
                         @Nullable String startedAt, @Nullable String updatedAt) {
    private static final int MAX_FILES = 256;
    private static final long MAX_INPUT_BYTES = 256L * 1024 * 1024;

    public record Input(String path, long size, String sha256) {}

    public static void validate(ExperimentOptions options, int files, long bytes) {
        options.validate();
        if (files < 1 || files > MAX_FILES
                || bytes > MAX_INPUT_BYTES)
            throw new Rejection(Rejection.Reason.INVALID, "Invalid experiment mode or upload size");
    }

    public static Experiment create(ExperimentId id, Instant now, ExperimentOptions options, List<Input> inputs,
                                    @Nullable ExperimentId previous) {
        var status = options.importing() ? JobStatus.COMPLETE : JobStatus.QUEUED;
        return new Experiment(id, status, now.toString(), options, List.copyOf(inputs), previous, null, null, null);
    }

    public void requireResumable() {
        if (status.active() || options.importing())
            throw new Rejection(Rejection.Reason.CONFLICT, "This job cannot be continued");
    }

    public Experiment transition(JobStatus next, String message, Instant now) {
        if (status == next) return this;
        if (!status.active() || next == JobStatus.QUEUED || next == JobStatus.RUNNING && status != JobStatus.QUEUED)
            throw new Rejection(Rejection.Reason.CONFLICT, "Invalid experiment status transition");
        return new Experiment(id, next, createdAt, options, inputs, continuedFrom, message,
                next == JobStatus.RUNNING ? now.toString() : startedAt, now.toString());
    }
}
