package org.kohmar.web.experiment.domain;

import java.time.Instant;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;

public record ExperimentId(UUID value) implements org.kohmar.web.shared.domain.UuidIdentifier {
    public static ExperimentId generate(Instant now) {
        var random = ThreadLocalRandom.current();
        long most = (now.toEpochMilli() << 16) | 0x7000L | random.nextInt(0x1000);
        long least = (random.nextLong() & 0x3fff_ffff_ffff_ffffL) | 0x8000_0000_0000_0000L;
        return new ExperimentId(new UUID(most, least));
    }

    @Override
    public String toString() {
        return value.toString();
    }
}
