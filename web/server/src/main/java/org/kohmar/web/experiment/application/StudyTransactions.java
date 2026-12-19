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
        if (!stand.available()) throw new Rejected("unavailable", "stand_profile");
        var plan = planner.freeze(key.id(), preview);
        store.lock();
        if (store.replay(key.owner(), token, fingerprint).isPresent()) return;
        var study = store.require(key);
        study.checkStart(version, hash, preview);
        quota(key.owner(), false, preview);
        store.freeze(key, plan, preview.bytes());
        store.transition(study, Status.QUEUED, null);
        store.remember(key, token, fingerprint);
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
