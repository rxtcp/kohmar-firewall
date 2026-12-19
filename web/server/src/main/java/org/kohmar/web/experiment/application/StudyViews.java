package org.kohmar.web.experiment.application;

import java.util.List;
import org.jspecify.annotations.Nullable;
import org.kohmar.web.experiment.domain.JobKey;
import org.kohmar.web.experiment.domain.Study.RunId;

public interface StudyViews {
    String card(JobKey key);
    long revision(JobKey key);
    List<String> history(String owner, int offset, int limit);
    List<String> runs(JobKey key, @Nullable String phase, int offset, int limit);
    String run(JobKey key, RunId run);
}
