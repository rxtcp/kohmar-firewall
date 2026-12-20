package org.kohmar.web.experiment.application;

import java.util.List;
import java.util.Optional;
import org.jspecify.annotations.Nullable;
import org.kohmar.web.experiment.domain.JobKey;
import org.kohmar.web.experiment.domain.Study;
import org.kohmar.web.experiment.domain.Study.Artifact;
import org.kohmar.web.experiment.domain.Study.AttemptId;
import org.kohmar.web.experiment.domain.Study.Phase;
import org.kohmar.web.experiment.domain.Study.Rejected;
import org.kohmar.web.experiment.domain.Study.Status;
import org.kohmar.web.experiment.domain.Study.Work;
import org.kohmar.web.experiment.domain.StudyStore;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@Transactional
class StudyLedger implements StudyAccounting {
    private final StudyStore store;

    StudyLedger(StudyStore store) { this.store = store; }

    @Override public Optional<Work> active() { return store.lease(); }

    @Override public Optional<Work> claim() {
        store.lock();
        if (store.lease().isPresent()) return Optional.empty();
        return store.next().map(key -> {
            var study = store.require(key);
            if (study.status() == Status.QUEUED) store.transition(study, Status.RUNNING, null);
            return store.claim(key);
        });
    }

    private Optional<Work> current(Work work) {
        store.lock();
        return store.lease().filter(lease -> lease.attempt().equals(work.attempt()) && lease.generation() == work.generation());
    }

    @Override public void progress(Work work, Phase phase) {
        current(work).filter(l -> l.phase() != phase).ifPresent(l -> store.progress(l, phase));
    }

    @Override public void counts(Work work, long acknowledged, long dropped) {
        current(work).ifPresent(lease -> store.counts(lease, acknowledged, dropped));
    }

    @Override public boolean cancelling(Work work) {
        return store.expired(work) || store.require(work.key()).status() == Status.CANCELLING;
    }

    @Override public List<Artifact> intent(Work work, List<Artifact> files) {
        var lease = current(work).orElseThrow(() -> new Rejected("conflict", "lease"));
        var existing = store.files(lease.attempt());
        if (!existing.isEmpty()) return existing;
        if (store.indexedBytes(work.key()) + files.stream().mapToLong(Artifact::size).sum()
                > store.require(work.key()).reserved())
            throw new Rejected("quota", "bytes");
        store.intent(lease, files);
        return store.files(lease.attempt());
    }

    @Override public void finish(Work work, String reason, @Nullable String summary) {
        var lease = current(work);
        if (lease.isEmpty()) return;
        var active = lease.get();
        var key = work.key();
        var study = store.require(key);
        if (study.status() == Status.CANCELLING) {
            store.finish(active, Phase.CANCELLED, null, "cancelled");
            store.transition(study, Status.CANCELLED, "cancelled");
        } else if (!active.expired() && summary != null && active.phase() == Phase.VALIDATING
                && !store.files(active.attempt()).isEmpty() && reason.equals("ok")) {
            store.finish(active, Phase.COMPLETE, summary, null);
            if (store.allAccepted(key)) store.transition(study, Status.COMPLETE, null);
            else if (study.status() == Status.PAUSING) store.transition(study, Status.PAUSED, "requested");
        } else {
            boolean interrupted = active.number() < Study.MAX_ATTEMPTS
                    && (active.expired() || reason.equals("interrupted") || reason.equals("cancelled"));
            if (active.expired()) reason = "lease_expired";
            store.finish(active, interrupted ? Phase.INTERRUPTED : Phase.FAILED, null, reason);
            if (!interrupted) store.cancelWaiting(key);
            store.transition(study, interrupted ? Status.INTERRUPTED : Status.FAILED, reason);
        }
    }

    @Override public void damaged(Artifact file, String reason) {
        store.lock();
        store.damaged(file, reason);
    }

    @Override public List<Artifact> pending(Work work) {
        return current(work).map(l -> store.files(l.attempt())).orElseGet(List::of);
    }
    @Override public List<Artifact> registered() { return store.registered(); }
    @Override public List<JobKey> expired() { return store.expired(); }

    @Override public List<AttemptId> retire(JobKey key) {
        store.lock();
        if (!store.expired().contains(key)) return List.of();
        store.deleting(key);
        return store.attempts(key);
    }
}
