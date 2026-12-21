package org.kohmar.web.experiment.application;

import java.io.IOException;
import java.nio.file.NoSuchFileException;
import java.util.concurrent.atomic.AtomicBoolean;
import org.kohmar.web.experiment.domain.Study.Rejected;
import org.kohmar.web.experiment.domain.Study.Work;
import org.springframework.stereotype.Service;

@Service
class StudyWorker implements StudyExecution {
    private final StudyStand stand;
    private final StudyAccounting ledger;
    private final StudyCommands commands;
    private final StudyFiles files;
    // A claim is visible in PostgreSQL before the child has created its lease marker.
    private final AtomicBoolean executing = new AtomicBoolean();
    private volatile boolean stopping;

    StudyWorker(StudyStand stand, StudyAccounting ledger, StudyCommands commands, StudyFiles files) {
        this.stand = stand;
        this.ledger = ledger;
        this.commands = commands;
        this.files = files;
    }

    @Override public void stop() { stopping = true; }

    @Override public void reconcile() throws IOException {
        if (!executing.compareAndSet(false, true)) return;
        try {
            recover();
        } finally {
            executing.set(false);
        }
    }

    private void recover() throws IOException {
        for (var file : ledger.registered())
            files.damage(file).ifPresent(reason -> ledger.damaged(file, reason));
        var active = ledger.active();
        if (active.isPresent()) publish(active.get());
        for (var key : ledger.expired()) {
            files.delete(ledger.retire(key));
            commands.deleted(key);
        }
    }

    @Override public void step() throws IOException, InterruptedException {
        if (!executing.compareAndSet(false, true)) return;
        try {
            dispatch();
        } finally {
            executing.set(false);
        }
    }

    private void dispatch() throws IOException, InterruptedException {
        var existing = ledger.active();
        if (existing.isPresent()) {
            publish(existing.get());
            return;
        }
        if (stopping || !stand.available()) return;
        var claimed = ledger.claim();
        if (claimed.isEmpty()) return;
        var work = claimed.get();
        try {
            stand.execute(work, files.staging(), () -> stopping || ledger.cancelling(work),
                    phase -> ledger.progress(work, phase), (ack, dropped) -> ledger.counts(work, ack, dropped));
        } finally {
            publish(work);
        }
    }

    private void inspectPending(Work work) {
        for (var file : ledger.pending(work))
            files.damage(file).ifPresent(reason -> ledger.damaged(file, reason));
    }

    private void publish(Work work) throws IOException {
        // The coordinator owns both groups until it confirms cleanup by removing the marker.
        if (files.busy(work.attempt())) {
            stand.recover(work, files.staging());
            if (files.busy(work.attempt())) return;
        }
        try {
            var result = files.inspect(work);
            var indexed = ledger.intent(work, result.files());
            files.publish(work.attempt(), indexed);
            ledger.finish(work, result.reason(), result.summary());
        } catch (NoSuchFileException missing) {
            inspectPending(work);
            ledger.finish(work, "interrupted", null);
        } catch (IOException corrupt) {
            inspectPending(work);
            ledger.finish(work, "corrupt", null);
        } catch (Rejected rejected) {
            if (!rejected.reason.equals("quota")) throw rejected;
            ledger.finish(work, "disk_limit", null);
        }
    }
}
