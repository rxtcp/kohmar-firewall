package org.kohmar.web.experiment.application;

import org.jspecify.annotations.Nullable;
import org.kohmar.web.experiment.domain.ExperimentId;
import org.kohmar.web.experiment.domain.Study.Origin;
import org.kohmar.web.experiment.domain.Study.Plan;
import org.kohmar.web.experiment.domain.Study.Preview;

public interface StudyPlanner {
    Preview preview(byte[] request);
    Plan freeze(ExperimentId id, Preview preview, @Nullable Origin origin);
    String example();
    String codecExample();
    String scenarioCatalog();
}
