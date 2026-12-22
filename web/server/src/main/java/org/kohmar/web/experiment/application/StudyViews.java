package org.kohmar.web.experiment.application;

import java.util.List;
import org.jspecify.annotations.Nullable;
import org.kohmar.web.experiment.domain.JobKey;
import org.kohmar.web.experiment.domain.Study.RunId;

public interface StudyViews {
    String card(JobKey key);
    long revision(JobKey key);
    List<String> history(String owner, int offset, int limit);
    default List<String> runs(JobKey key, @Nullable String phase, int offset, int limit) {
        return runs(key, phase, null, offset, limit);
    }
    List<String> runs(JobKey key, @Nullable String phase, @Nullable String variant, int offset, int limit);
    List<String> variants(JobKey key);
    String run(JobKey key, RunId run);
}
