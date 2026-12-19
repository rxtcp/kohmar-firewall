package org.kohmar.web.bootstrap;

import jakarta.annotation.PreDestroy;
import java.io.IOException;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import org.kohmar.web.experiment.application.StudyExecution;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

@Component
@ConditionalOnProperty(name = "kohmar.interaction.dispatch", matchIfMissing = true)
class StudyDispatch {
    private final StudyExecution worker;
    private final java.util.concurrent.ExecutorService executor = Executors.newSingleThreadExecutor();
    private final AtomicBoolean running = new AtomicBoolean();
    private long nextCheck;

    StudyDispatch(StudyExecution worker) { this.worker = worker; }

    @Scheduled(fixedDelay = 500)
    public void dispatch() {
        if (!running.compareAndSet(false, true)) return;
        executor.execute(() -> {
            try {
                if (System.nanoTime() - nextCheck >= 0 || nextCheck == 0) {
                    worker.reconcile();
                    nextCheck = System.nanoTime() + java.util.concurrent.TimeUnit.HOURS.toNanos(1);
                }
                worker.step();
            } catch (InterruptedException stopped) {
                Thread.currentThread().interrupt();
            } catch (RuntimeException | IOException error) {
                LoggerFactory.getLogger(StudyDispatch.class).atWarn().addKeyValue("operation", "study_dispatch")
                        .addKeyValue("reason", error.getClass().getSimpleName()).log("Retrying study queue");
            } finally {
                running.set(false);
            }
        });
    }

    @PreDestroy
    void stop() {
        worker.stop();
        executor.close();
    }
}
