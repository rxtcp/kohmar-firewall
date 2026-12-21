package org.kohmar.web.experiment.domain.measurement;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.jspecify.annotations.Nullable;

public final class Measurements {
    public record Id(String source, String stream, String sequence, String direction) {}
    public record Entry(Id id, String correlation, String operation, String clock, boolean sender, int sendIndex,
                        String outcome, String level, boolean verified, boolean reordered, @Nullable Long scheduled,
                        @Nullable Long submitted, @Nullable Long received, @Nullable Long handled, @Nullable Long ack,
                        @Nullable Long deadline, int payload, @Nullable Long encoded, @Nullable Long framed,
                        @Nullable String batch) {}

    public record Report(boolean valid, String ackLevel, long missing, long conflicts, long planned, long submitted,
                         @Nullable Long delivered, long acknowledged, @Nullable Long unsent, @Nullable Long notDelivered,
                         @Nullable Long unconfirmed, long duplicates, long transmissions, long brokerAcks,
                         long late, long duringDrain, long timeouts, long errors, long reordered, long unmatched,
                         @Nullable Double unmatchedPercent, @Nullable Double lossPercent, @Nullable String lossReason,
                         @Nullable Double errorPercent, @Nullable Double timeoutPercent,
                         long payloadBytes, @Nullable Long encodedBytes, @Nullable Long framedBytes,
                         double plannedRate, double submittedRate, double usefulRate,
                         double plannedBytesPerSecond, double submittedBytesPerSecond, double usefulBytesPerSecond,
                         @Nullable Double drainFraction, Distribution generatorLag, Distribution rtt,
                         Distribution scheduledRtt, Distribution processing, Distribution oneWay,
                         @Nullable String oneWayReason) {}

    public enum Ack {
        HANDLER("handler"), COMMIT("commit"), EFFECT("effect");

        private final String level;

        Ack(String level) {
            this.level = level;
        }
    }

    private final Ack required;

    private static final class Operation {
        final List<Entry> sends = new ArrayList<>();
        final List<Entry> receipts = new ArrayList<>();
    }

    private final Map<Id, Operation> operations = new HashMap<>();
    private final long planned;
    private final long duration;
    private final long end;
    private final boolean receiverAvailable;
    private final Set<String> verifiedClocks;
    private final boolean sharedSenderBatches;

    public Measurements(long planned, long duration, long drain, boolean receiverAvailable, Set<String> verifiedClocks) {
        this(planned, duration, drain, receiverAvailable, verifiedClocks, Ack.HANDLER);
    }

    public Measurements(long planned, long duration, long drain, boolean receiverAvailable,
                        Set<String> verifiedClocks, Ack required) {
        this(planned, duration, drain, receiverAvailable, verifiedClocks, required, false);
    }

    public Measurements(long planned, long duration, long drain, boolean receiverAvailable,
                        Set<String> verifiedClocks, Ack required, boolean sharedSenderBatches) {
        this.required = required;
        if (planned < 0 || duration <= 0 || drain < 0) throw new IllegalArgumentException("window");
        this.planned = planned;
        this.duration = duration;
        this.end = Math.addExact(duration, drain);
        this.receiverAvailable = receiverAvailable;
        this.verifiedClocks = Set.copyOf(verifiedClocks);
        this.sharedSenderBatches = sharedSenderBatches;
    }

    public void add(Entry entry) {
        var operation = operations.computeIfAbsent(entry.id(), ignored -> new Operation());
        (entry.sender() ? operation.sends : operation.receipts).add(entry);
    }

    private static Distribution distribution(List<Long> values) {
        return Distribution.of(values.stream().mapToLong(Long::longValue).toArray());
    }

    private static @Nullable Double percent(long n, long total) {
        return total == 0 ? null : 100.0 * n / total;
    }

    public Report finish(long missing) {
        if (missing < 0) throw new IllegalArgumentException("missing");
        return new Totals().report(missing);
    }

    private final class Totals {
        private long submitted, delivered, acknowledged, duplicates, transmissions, broker, late, drained;
        private long timeouts, errors, reordered, conflicts, unmatched, scheduled, usefulBytes, duringWindow;
        private long payload, encoded, framed, plannedBytes, submittedBytes;
        private boolean encodedKnown = true;
        private boolean framedKnown = true;
        private boolean incompatible;
        private final Map<List<String>, Long> batches = new HashMap<>();
        private final List<Long> lag = new ArrayList<>();
        private final List<Long> rtt = new ArrayList<>();
        private final List<Long> fromSchedule = new ArrayList<>();
        private final List<Long> handling = new ArrayList<>();
        private final List<Long> forward = new ArrayList<>();

        private void volume(Entry row) {
            transmissions++;
            payload = Math.addExact(payload, row.payload());
            if (row.encoded() == null) encodedKnown = false;
            else encoded = Math.addExact(encoded, row.encoded());
            if (row.framed() == null) {
                framedKnown = false;
                return;
            }
            if (row.batch() != null) {
                var key = sharedSenderBatches ? List.of(row.clock(), row.id().direction(), row.batch())
                        : List.of(row.id().source(), row.id().stream(), row.id().direction(), Integer.toString(row.sendIndex()), row.batch());
                Long previous = batches.putIfAbsent(key, row.framed());
                if (previous != null) {
                    if (!previous.equals(row.framed())) conflicts++;
                    return;
                }
            }
            framed = Math.addExact(framed, row.framed());
        }

        private boolean matches(Entry first, Entry row) {
            return first.correlation().equals(row.correlation()) && first.operation().equals(row.operation())
                    && first.payload() == row.payload();
        }

        private void collect(Operation op) {
            if (op.sends.isEmpty()) {
                unmatched++;
                conflicts++;
                return;
            }
            scheduled++;
            op.sends.sort(java.util.Comparator.comparingInt(Entry::sendIndex));
            Entry first = op.sends.getFirst();
            plannedBytes = Math.addExact(plannedBytes, first.payload());
            Long due = first.scheduled();
            if (due == null || due < 0 || due >= duration) {
                conflicts++;
                return;
            }
            Entry confirmed = null;
            boolean timedOut = false;
            var indices = new HashSet<Integer>();
            for (var row : op.sends) {
                if (!matches(first, row) || !due.equals(row.scheduled()) || !indices.add(row.sendIndex())
                        || !row.clock().equals(first.clock())) conflicts++;
                if (row.outcome().equals("timeout")) timedOut = true;
                if (row.submitted() == null) continue;
                volume(row);
                if (row.submitted() < due) conflicts++;
                if (row.ack() == null) continue;
                if (row.ack() < row.submitted()) {
                    conflicts++;
                    continue;
                }
                if (row.level().equals("broker")) broker++;
                if (required.level.equals(row.level()) && row.ack() <= end && row.verified()
                        && (confirmed == null || row.ack() < java.util.Objects.requireNonNull(confirmed.ack())))
                    confirmed = row;
            }
            Long start = first.submitted();
            if (start == null) {
                if (!op.receipts.isEmpty() || confirmed != null || op.sends.size() > 1) conflicts++;
                errors++;
                return;
            }
            submitted++;
            if (start < duration) {
                duringWindow++;
                submittedBytes = Math.addExact(submittedBytes, first.payload());
            }
            if (start >= due) lag.add(start - due);
            int handled = 0;
            for (var receipt : op.receipts) {
                var received = receipt.received();
                var done = receipt.handled();
                if (received == null || !matches(first, receipt) || !indices.contains(receipt.sendIndex())
                        || !receipt.verified()) {
                    conflicts++;
                    continue;
                }
                if (receipt.reordered()) reordered++;
                if (done == null) continue;
                if (done < received) {
                    conflicts++;
                    continue;
                }
                if (++handled > 1) {
                    duplicates++;
                    continue;
                }
                delivered++;
                handling.add(done - received);
                if (!first.clock().equals(receipt.clock()) || !verifiedClocks.contains(first.clock()))
                    incompatible = true;
                else if (received < start) conflicts++;
                else forward.add(received - start);
            }
            if (handled == 0) unmatched++;
            if (timedOut) timeouts++;
            if (confirmed == null) {
                errors++;
                return;
            }
            if (handled == 0 && receiverAvailable) conflicts++;
            long ack = java.util.Objects.requireNonNull(confirmed.ack());
            acknowledged++;
            if (ack >= duration) drained++;
            else usefulBytes = Math.addExact(usefulBytes, first.payload());
            if (confirmed.outcome().equals("late") || (confirmed.deadline() != null && ack > confirmed.deadline())) {
                late++;
                errors++;
            } else if (confirmed.outcome().equals("ok") && ack >= start) {
                rtt.add(ack - start);
                fromSchedule.add(ack - due);
            } else errors++;
        }

        Report report(long missing) {
            operations.values().forEach(this::collect);
            boolean full = scheduled == planned && missing == 0 && conflicts == 0;
            boolean known = full && receiverAvailable;
            double scale = 1_000_000_000.0 / duration;
            String reason = !full ? "incomplete_journal" : !receiverAvailable ? "receiver_missing"
                    : submitted == 0 ? "no_submissions" : null;
            return new Report(known, required.level, missing, conflicts, planned, submitted, known ? delivered : null, acknowledged,
                    full ? planned - submitted : null, known ? submitted - delivered : null, known ? delivered - acknowledged : null,
                    duplicates, transmissions, broker, late, drained, timeouts, errors, reordered, unmatched,
                    percent(unmatched, submitted), known ? percent(submitted - delivered, submitted) : null, reason,
                    percent(errors, planned), percent(timeouts, planned), payload,
                    encodedKnown && transmissions > 0 ? encoded : null, framedKnown && transmissions > 0 ? framed : null,
                    planned * scale, duringWindow * scale, (acknowledged - drained) * scale,
                    plannedBytes * scale, submittedBytes * scale, usefulBytes * scale,
                    acknowledged == 0 ? null : (double) drained / acknowledged, distribution(lag),
                    distribution(rtt), distribution(fromSchedule), distribution(handling), distribution(forward),
                    incompatible ? "incompatible_clocks" : forward.isEmpty() ? "no_pairs" : null);
        }
    }
}
