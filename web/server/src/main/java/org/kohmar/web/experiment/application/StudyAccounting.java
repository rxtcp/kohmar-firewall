package org.kohmar.web.experiment.application;

import java.util.List;
import java.util.Optional;
import org.jspecify.annotations.Nullable;
import org.kohmar.web.experiment.domain.JobKey;
import org.kohmar.web.experiment.domain.Study.Artifact;
import org.kohmar.web.experiment.domain.Study.AttemptId;
import org.kohmar.web.experiment.domain.Study.Phase;
import org.kohmar.web.experiment.domain.Study.Work;

public interface StudyAccounting {
    Optional<Work> active();
    Optional<Work> claim();
    void progress(Work work, Phase phase);
    void counts(Work work, long acknowledged, long dropped);
    boolean cancelling(Work work);
    List<Artifact> intent(Work work, List<Artifact> files);
    void finish(Work work, String reason, @Nullable String summary);
    void damaged(Artifact file, String reason);
    List<Artifact> pending(Work work);
    List<Artifact> registered();
    List<JobKey> expired();
    List<AttemptId> retire(JobKey key);
}
