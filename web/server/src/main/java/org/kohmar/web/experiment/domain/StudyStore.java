package org.kohmar.web.experiment.domain;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.jspecify.annotations.Nullable;
import org.kohmar.web.experiment.domain.Study.Artifact;
import org.kohmar.web.experiment.domain.Study.AttemptId;
import org.kohmar.web.experiment.domain.Study.FileId;
import org.kohmar.web.experiment.domain.Study.Phase;
import org.kohmar.web.experiment.domain.Study.Plan;
import org.kohmar.web.experiment.domain.Study.Preview;
import org.kohmar.web.experiment.domain.Study.Status;
import org.kohmar.web.experiment.domain.Study.Work;

public interface StudyStore {
    void lock();
    Optional<JobKey> replay(String owner, UUID token, String fingerprint);
    void remember(JobKey key, UUID token, String fingerprint);
    Study require(JobKey key);
    StudyQuota usage(@Nullable String owner);
    void draft(JobKey key, Preview preview, boolean create);
    void freeze(JobKey key, Plan plan, long bytes);
    void transition(Study study, Status status, @Nullable String reason);
    void cancelWaiting(JobKey key);
    boolean hasDependents(JobKey key);
    void deleting(JobKey key);
    void delete(JobKey key);
    List<JobKey> expired();
    Optional<JobKey> next();
    Optional<Work> lease();
    Work claim(JobKey key);
    void progress(Work work, Phase phase);
    void counts(Work work, long acknowledged, long dropped);
    void finish(Work work, Phase phase, @Nullable String summary, @Nullable String reason);
    boolean allAccepted(JobKey key);
    long indexedBytes(JobKey key);
    void intent(Work work, List<Artifact> files);
    List<Artifact> files(AttemptId attempt);
    List<Artifact> registered();
    void damaged(Artifact file, String reason);
    Artifact download(JobKey key, FileId file);
    List<AttemptId> attempts(JobKey key);
}
