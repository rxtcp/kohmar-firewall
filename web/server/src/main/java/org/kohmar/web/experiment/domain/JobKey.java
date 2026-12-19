package org.kohmar.web.experiment.domain;

import org.kohmar.web.shared.domain.Rejection;

public record JobKey(String owner, ExperimentId id) {
    public JobKey {
        if (!owner.matches("[A-Za-z0-9_-]{1,64}"))
            throw new Rejection(Rejection.Reason.INVALID, "Invalid experiment owner");
    }
}
