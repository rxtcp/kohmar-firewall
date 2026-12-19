package org.kohmar.web.experiment.application;

import jakarta.annotation.PreDestroy;
import java.io.IOException;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import org.kohmar.web.experiment.application.ExperimentFiles.Outcome;
import org.kohmar.web.experiment.domain.ExperimentOptions;
import org.kohmar.web.experiment.domain.JobKey;
import org.kohmar.web.experiment.domain.JobStatus;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

@Service
class ExperimentQueue implements JobExecution {
    private final Evaluator evaluator;
    private final ExperimentMetadata metadata;
    private final ExperimentFiles files;
    private final Map<JobKey, AtomicBoolean> live = new HashMap<>();
    private final Map<JobKey, Outcome> pending = new HashMap<>();
    private volatile boolean stopping;
    private final ThreadPoolExecutor executor = new ThreadPoolExecutor(1, 1, 0, TimeUnit.SECONDS,
            new ArrayBlockingQueue<>(8));

    ExperimentQueue(Evaluator evaluator, ExperimentMetadata metadata, ExperimentFiles files) {
        this.evaluator = evaluator;
        this.metadata = metadata;
        this.files = files;
    }

    @Override
    public synchronized void recover() throws IOException {
        for (var entry : files.outcomes().entrySet()) save(entry.getKey(), entry.getValue());
        metadata.interruptActiveJobs();
    }

    @Override
    public synchronized boolean active(JobKey key) {
        return live.containsKey(key) || pending.containsKey(key);
    }

    @Override
    public synchronized void schedule(JobKey key, ExperimentOptions options) {
        var cancelled = new AtomicBoolean();
        live.put(key, cancelled);
        try {
            executor.execute(() -> execute(key, options, cancelled));
        } catch (RejectedExecutionException full) {
            finish(key, new Outcome(JobStatus.FAILED, "Experiment queue is full"));
        }
    }

    @Override
    public synchronized void cancel(JobKey key) {
        var cancelled = live.get(key);
        if (cancelled != null) {
            cancelled.set(true);
            metadata.update(key, JobStatus.CANCELLING, "Cancellation requested");
        }
    }

    private synchronized void start(JobKey key, AtomicBoolean cancelled) throws InterruptedException {
        if (cancelled.get()) throw new InterruptedException();
        metadata.update(key, JobStatus.RUNNING, "");
    }

    private void execute(JobKey key, ExperimentOptions options, AtomicBoolean cancelled) {
        Outcome outcome;
        try {
            start(key, cancelled);
            outcome = new Outcome(JobStatus.COMPLETE, evaluator.run(files.directory(key), options, cancelled));
        } catch (InterruptedException stopped) {
            outcome = stopping ? new Outcome(JobStatus.INTERRUPTED, "Server stopped during the job")
                    : new Outcome(JobStatus.CANCELLED, "Job cancelled");
        } catch (IOException failed) {
            outcome = new Outcome(JobStatus.FAILED, Objects.requireNonNullElse(failed.getMessage(), "Experiment failed"));
        } catch (RuntimeException failed) {
            logFailure(key, "Experiment failed", failed);
            outcome = new Outcome(JobStatus.FAILED, "Experiment failed");
        }
        finish(key, outcome);
    }

    private synchronized void finish(JobKey key, Outcome outcome) {
        live.remove(key);
        pending.put(key, outcome);
        try {
            files.journal(key, outcome);
        } catch (IOException | RuntimeException error) {
            logFailure(key, "Cannot journal experiment result", error);
        }
        flush(key, outcome);
    }

    @Scheduled(fixedDelay = 2000)
    synchronized void retryOutcomes() {
        Map.copyOf(pending).forEach(this::flush);
    }

    private void flush(JobKey key, Outcome outcome) {
        try {
            save(key, outcome);
            pending.remove(key);
        } catch (IOException | RuntimeException error) {
            logFailure(key, "Will retry experiment result", error);
        }
    }

    private void save(JobKey key, Outcome outcome) throws IOException {
        metadata.update(key, outcome.status(), outcome.detail());
        files.clearOutcome(key);
    }

    private static void logFailure(JobKey key, String message, Exception failure) {
        LoggerFactory.getLogger(ExperimentQueue.class).atError()
                .addKeyValue("experiment.id", key.id().toString())
                .addKeyValue("error.type", failure.getClass().getName()).log(message);
    }

    @PreDestroy
    void stop() throws InterruptedException {
        synchronized (this) {
            stopping = true;
            live.values().forEach(flag -> flag.set(true));
            executor.shutdown();
        }
        executor.awaitTermination(15, TimeUnit.SECONDS);
    }
}
