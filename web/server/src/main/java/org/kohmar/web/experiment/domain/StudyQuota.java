package org.kohmar.web.experiment.domain;

import org.kohmar.web.experiment.domain.Study.Rejected;

public record StudyQuota(int studies, int series, int waiting, long bytes) {
    public static final StudyQuota OWNER = new StudyQuota(32, 2, 2000, 10L << 30);
    public static final StudyQuota SERVICE = new StudyQuota(256, 4, 4000, 16L << 30);

    public void check(StudyQuota used, boolean creating, int attempts, long reservation) {
        if (creating && used.studies >= studies) throw new Rejected("quota", "studies");
        if (!creating && used.series >= series) throw new Rejected("quota", "series");
        if (used.waiting + attempts > waiting) throw new Rejected("quota", "waiting");
        if (used.bytes + reservation > bytes) throw new Rejected("quota", "bytes");
    }
}
