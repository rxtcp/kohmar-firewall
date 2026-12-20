package org.kohmar.web.experiment.application;

import java.util.List;
import java.util.UUID;
import org.kohmar.web.experiment.domain.JobKey;
import org.kohmar.web.experiment.domain.Study.Artifact;
import org.kohmar.web.experiment.domain.Study.AttemptId;
import org.kohmar.web.experiment.domain.Study.FileId;
import org.kohmar.web.experiment.domain.Study.Preview;

public interface StudyCommands {
    JobKey create(String owner, UUID token, Preview preview);
    void revise(JobKey key, long version, Preview preview);
    void start(JobKey key, UUID token, long version, String hash);
    void cancel(JobKey key, UUID token);
    void pause(JobKey key, UUID token);
    void resume(JobKey key, UUID token);
    JobKey reproduce(JobKey parent, UUID token, String relation, String fingerprint, Preview preview);
    Artifact download(JobKey key, FileId id);
    List<AttemptId> remove(JobKey key);
    void deleted(JobKey key);
}
