package org.kohmar.web.experiment.domain;

import org.kohmar.web.shared.domain.ValuedEnum;

public enum JobStatus implements ValuedEnum<String> {
    QUEUED("queued"), RUNNING("running"), CANCELLING("cancelling"), COMPLETE("complete"),
    FAILED("failed"), CANCELLED("cancelled"), INTERRUPTED("interrupted");

    private final String code;

    JobStatus(String code) {
        this.code = code;
    }

    @Override
    public String value() {
        return code;
    }

    public boolean active() {
        return this == QUEUED || this == RUNNING || this == CANCELLING;
    }
}
