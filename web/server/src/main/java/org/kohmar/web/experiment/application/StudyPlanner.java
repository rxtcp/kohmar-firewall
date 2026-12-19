package org.kohmar.web.experiment.application;

import org.kohmar.web.experiment.domain.ExperimentId;
import org.kohmar.web.experiment.domain.Study.Plan;
import org.kohmar.web.experiment.domain.Study.Preview;

public interface StudyPlanner {
    Preview preview(byte[] request);
    Plan freeze(ExperimentId id, Preview preview);
    String example();
}
