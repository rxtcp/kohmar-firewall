package org.kohmar.web.experiment.application;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.kohmar.web.experiment.domain.ExperimentId;
import org.kohmar.web.experiment.domain.JobKey;
import org.kohmar.web.experiment.domain.Study.Artifact;
import org.kohmar.web.experiment.domain.Study.AttemptId;
import org.kohmar.web.experiment.domain.Study.FileId;
import org.kohmar.web.experiment.domain.Study.Origin;
import org.kohmar.web.experiment.domain.Study.Preview;
import org.kohmar.web.experiment.domain.Study.Rejected;
import org.kohmar.web.experiment.domain.Study.Status;
import org.kohmar.web.experiment.domain.StudyQuota;
import org.kohmar.web.experiment.domain.StudyStore;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@Transactional
class StudyTransactions implements StudyCommands {
    private final StudyStore store;
    private final StudyPlanner planner;
    private final StudyStand stand;

    StudyTransactions(StudyStore store, StudyPlanner planner, StudyStand stand) {
        this.store = store;
        this.planner = planner;
        this.stand = stand;
    }

    private void quota(String owner, boolean create, Preview preview) {
        int waiting = create ? 0 : preview.runs();
        long bytes = create ? 0 : preview.bytes();
        StudyQuota.OWNER.check(store.usage(owner), create, waiting, bytes);
        StudyQuota.SERVICE.check(store.usage(null), create, waiting, bytes);
    }

    @Override public JobKey create(String owner, UUID token, Preview preview) {
        store.lock();
        String fingerprint = "create/" + preview.hash();
        var replay = store.replay(owner, token, fingerprint);
        if (replay.isPresent()) return replay.get();
        quota(owner, true, preview);
        var key = new JobKey(owner, ExperimentId.generate(Instant.now()));
        store.draft(key, preview, true);
        store.remember(key, token, fingerprint);
        return key;
    }

    @Override public void revise(JobKey key, long version, Preview preview) {
        store.lock();
        if (store.origin(key).isPresent()) throw new Rejected("conflict", "origin");
        store.require(key).checkDraft(version);
        store.draft(key, preview, false);
    }

    @Override public void start(JobKey key, UUID token, long version, String hash) {
        String fingerprint = "start/" + key.id() + "/" + version + "/" + hash;
        if (store.replay(key.owner(), token, fingerprint).isPresent()) return;
        var current = store.require(key);
        if (current.status() != Status.DRAFT && store.replay(key.owner(), token, fingerprint).isPresent()) return;
        var preview = planner.preview(current.request().getBytes(StandardCharsets.UTF_8));
        current.checkStart(version, hash, preview);
        if (!stand.available(preview)) throw new Rejected("unavailable", "stand_profile");
        var origin = store.origin(key);
        if (origin.isPresent() && !origin.get().fingerprint().equals(preview.fingerprint()))
            throw new Rejected("conflict", "environment");
        var plan = planner.freeze(key.id(), preview, origin.orElse(null));
        store.lock();
        if (store.replay(key.owner(), token, fingerprint).isPresent()) return;
        var study = store.require(key);
        study.checkStart(version, hash, preview);
        quota(key.owner(), false, preview);
        store.freeze(key, plan, preview.bytes());
        store.transition(study, Status.QUEUED, null);
        store.remember(key, token, fingerprint);
    }

    @Override public JobKey reproduce(JobKey parent, UUID token, String relation, String fingerprint, Preview preview) {
        var origin = new Origin(parent.id(), relation, fingerprint);
        String action = relation + "/" + parent.id() + "/" + fingerprint + "/" + preview.hash();
        store.lock();
        var replay = store.replay(parent.owner(), token, action);
        if (replay.isPresent()) return replay.get();
        var source = store.require(parent);
        if (source.status() == Status.DRAFT || !fingerprint.equals(preview.fingerprint())
                || relation.equals("reproduce") && !source.request().equals(preview.request()))
            throw new Rejected("conflict", "origin");
        quota(parent.owner(), true, preview);
        var key = new JobKey(parent.owner(), ExperimentId.generate(Instant.now()));
        store.draft(key, preview, true);
        store.link(key, origin);
        store.remember(key, token, action);
        return key;
    }

    @Override public void pause(JobKey key, UUID token) {
        store.lock();
        String action = "pause/" + key.id();
        if (store.replay(key.owner(), token, action).isPresent()) return;
        var study = store.require(key);
        if (study.status() == Status.RUNNING) {
            store.transition(study, Status.PAUSING, "requested");
            if (store.lease().filter(work -> work.key().equals(key)).isEmpty())
                store.transition(store.require(key), Status.PAUSED, "requested");
        } else {
            if (study.status() != Status.QUEUED) throw new Rejected("conflict", "status");
            store.transition(study, Status.PAUSED, "requested");
        }
        store.remember(key, token, action);
    }

    @Override public void resume(JobKey key, UUID token) {
        String action = "resume/" + key.id();
        if (store.replay(key.owner(), token, action).isPresent()) return;
        var current = store.require(key);
        var plan = planner.preview(current.request().getBytes(StandardCharsets.UTF_8));
        if (!stand.available(plan)) throw new Rejected("unavailable", "stand_profile");
        store.lock();
        if (store.replay(key.owner(), token, action).isPresent()) return;
        var study = store.require(key);
        if (study.status() != Status.PAUSED && study.status() != Status.INTERRUPTED)
            throw new Rejected("conflict", "status");
        if (!study.hash().equals(plan.hash()) || !store.intact(key)
                || !store.fingerprint(key).filter(plan.fingerprint()::equals).isPresent())
            throw new Rejected("conflict", "environment");
        int retries = study.status() == Status.INTERRUPTED ? 1 : 0;
        StudyQuota.OWNER.check(store.usage(key.owner()), false, retries, 0);
        StudyQuota.SERVICE.check(store.usage(null), false, retries, 0);
        if (retries == 1) store.retryInterrupted(key);
        store.transition(study, Status.QUEUED, null);
        store.remember(key, token, action);
    }

    @Override public void cancel(JobKey key, UUID token) {
        store.lock();
        String fingerprint = "cancel/" + key.id();
        if (store.replay(key.owner(), token, fingerprint).isPresent()) return;
        var study = store.require(key);
        store.transition(study, Status.CANCELLING, "requested");
        store.cancelWaiting(key);
        if (store.lease().filter(work -> work.key().equals(key)).isEmpty())
            store.transition(store.require(key), Status.CANCELLED, "cancelled");
        store.remember(key, token, fingerprint);
    }

    @Transactional(readOnly = true)
    @Override public Artifact download(JobKey key, FileId id) { return store.download(key, id); }

    @Override public List<AttemptId> remove(JobKey key) {
        store.lock();
        store.require(key).checkDeletion(store.hasDependents(key));
        store.deleting(key);
        return store.attempts(key);
    }

    @Override public void deleted(JobKey key) {
        store.lock();
        store.delete(key);
    }
}
