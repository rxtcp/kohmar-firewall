package org.kohmar.web.experiment.domain;

import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.jspecify.annotations.Nullable;
import org.kohmar.web.shared.domain.UuidIdentifier;
import org.kohmar.web.shared.domain.ValuedEnum;

public record Study(JobKey key, Status status, long version, String request, String hash, long reserved) {
    public enum Status implements ValuedEnum<String> {
        DRAFT("draft"), QUEUED("queued"), RUNNING("running"), PAUSING("pausing"), PAUSED("paused"),
        CANCELLING("cancelling"), COMPLETE("complete"), FAILED("failed"), CANCELLED("cancelled"),
        INTERRUPTED("interrupted");

        private final String code;
        Status(String code) { this.code = code; }
        @Override public String value() { return code; }

        public boolean terminal() { return this == COMPLETE || this == FAILED || this == CANCELLED; }

        public Status to(Status next) {
            boolean allowed = switch (this) {
                case DRAFT -> next == QUEUED;
                case QUEUED -> next == PAUSED || next == RUNNING || next == CANCELLING || next == INTERRUPTED || next == FAILED;
                case RUNNING -> next == PAUSING || next == CANCELLING || next == COMPLETE
                        || next == INTERRUPTED || next == FAILED;
                case PAUSING -> next == COMPLETE || next == PAUSED || next == CANCELLING || next == INTERRUPTED || next == FAILED;
                case INTERRUPTED, PAUSED -> next == QUEUED || next == CANCELLING;
                case CANCELLING -> next == CANCELLED || next == INTERRUPTED || next == FAILED;
                case COMPLETE, FAILED, CANCELLED -> false;
            };
            if (!allowed) throw new Rejected("conflict", "status");
            return next;
        }
    }

    public enum Phase implements ValuedEnum<String> {
        QUEUED("queued"), PREPARING("preparing"), WARMING("warming_up"), MEASURING("measuring"),
        DRAINING("draining"), VALIDATING("validating"), COMPLETE("complete"), FAILED("failed"),
        CANCELLED("cancelled"), INTERRUPTED("interrupted");

        private final String code;
        Phase(String code) { this.code = code; }
        @Override public String value() { return code; }

        public Phase to(Phase next) {
            boolean abort = next == FAILED || next == CANCELLED || next == INTERRUPTED;
            boolean allowed = switch (this) {
                case QUEUED -> abort || next == PREPARING;
                case PREPARING -> abort || next == WARMING || next == MEASURING;
                case WARMING -> abort || next == MEASURING;
                case MEASURING -> abort || next == DRAINING;
                case DRAINING -> abort || next == VALIDATING;
                case VALIDATING -> abort || next == COMPLETE;
                case COMPLETE, FAILED, CANCELLED, INTERRUPTED -> false;
            };
            if (!allowed) throw new Rejected("conflict", "phase");
            return next;
        }
    }

    public record RunId(UUID value) implements UuidIdentifier {}
    public record AttemptId(UUID value) implements UuidIdentifier {}
    public record ArchiveId(UUID value) implements UuidIdentifier {}
    public record FileId(UUID value) implements UuidIdentifier {
        public static FileId generate() { return new FileId(ExperimentId.generate(Instant.now()).value()); }
    }
    public record Run(RunId run, AttemptId attempt, String variant, int repeat) {}
    public record Unit(String variant, String manifest, String settings) {}
    public record Plan(String manifest, List<Unit> units, List<Run> runs, String proof) {}
    public record Origin(ExperimentId parent, String relation, String fingerprint) {
        public Origin {
            if (!relation.equals("reproduce") && !relation.equals("derive")) throw new Rejected("invalid", "relation");
        }
    }
    public enum Level { TRANSPORT, CODEC }
    public record Preview(Level level, String request, String normalized, String hash, StudyMatrix matrix,
                          List<Unit> units, String proof, String fingerprint) {
        public int runs() { return matrix.order().size(); }
        public long seconds() { return matrix.seconds(); }
        public long bytes() { return matrix.bytes(); }
    }
    public record Work(JobKey key, AttemptId attempt, String manifest, int repeat, long generation, Phase phase,
                       int number, boolean expired, String proof) {}
    public static final int MAX_ATTEMPTS = 2;

    public record Artifact(FileId id, AttemptId attempt, String name, long size, String sha256, String state) {
        public Artifact {
            if (!name.matches("(?:(?:java|cpp)/(?:index[.]json|block-[0-9]+[.]jsonl)|"
                    + "(?:java|cpp)/frame[.]bin|(?:messages|transport|service|unary)[.]proto|messages[.](?:fbs|capnp)|binary-v1[.]json|"
                    + "(?:polls|handler)[.]jsonl|"
                    + "resource-[0-9]+[.]jsonl|(?:source|summary|schema|events|report|result|plan|before|after|sender|broker|fault|network|resource-index)[.]json)")
                    || size < 0 || size > 64L << 20 || !sha256.matches("[0-9a-f]{64}"))
                throw new Rejected("integrity", "artifact");
        }
    }

    public void checkDraft(long expected) {
        if (version != expected || status != Status.DRAFT) throw new Rejected("conflict", "version");
    }

    public void checkStart(long expected, String digest, Preview preview) {
        checkDraft(expected);
        if (!hash.equals(digest) || !hash.equals(preview.hash()) || !request.equals(preview.request()))
            throw new Rejected("conflict", "plan_sha256");
    }

    public void checkDeletion(boolean hasChildren) {
        if (hasChildren || !(status.terminal() || status == Status.DRAFT || status == Status.INTERRUPTED))
            throw new Rejected("conflict", hasChildren ? "dependents" : "active");
    }

    public static final class Rejected extends RuntimeException {
        public final String reason;
        public final String field;
        public Rejected(String reason, String field) {
            super(reason);
            this.reason = reason;
            this.field = field;
        }
        public static Rejected missing() { return new Rejected("missing", "id"); }
    }
}
