package org.kohmar.web.experiment.application;

import org.kohmar.web.experiment.domain.JobKey;
import org.kohmar.web.experiment.domain.Study.AttemptId;
import org.kohmar.web.experiment.domain.Study.RunId;
import org.kohmar.web.shared.domain.ValuedEnum;

public interface StudyObservations {
    enum Kind implements ValuedEnum<String> {
        SENDER("sender"), RECEIVER("receiver"), RESOURCES("resources");

        private final String code;
        Kind(String code) { this.code = code; }
        @Override public String value() { return code; }
    }

    String page(JobKey study, RunId run, AttemptId attempt, Kind kind, long offset, int limit);
    String series(JobKey study, RunId run, AttemptId attempt, Kind kind, String metric, int bins);
}
