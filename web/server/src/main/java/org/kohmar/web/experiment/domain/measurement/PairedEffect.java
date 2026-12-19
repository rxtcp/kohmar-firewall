package org.kohmar.web.experiment.domain.measurement;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

public record PairedEffect(List<Long> differences, List<@Nullable Double> ratios, List<String> missing,
                           @Nullable Long median, @Nullable Interval interval, @Nullable Interval adjusted,
                           boolean sufficient, long seed, int draws, int hypotheses) {
    public record Pair(@Nullable Long control, @Nullable Long candidate, @Nullable String reason) {}
    public record Interval(long low, long high) {}

    private static Interval bounds(long[] sorted, int family) {
        long denominator = 40L * family;
        int offset = (int) (sorted.length / denominator);
        int low = (int) ((sorted.length - 1) / denominator);
        return new Interval(sorted[low], sorted[sorted.length - offset - 1]);
    }

    public static PairedEffect compare(List<Pair> pairs, long seed, int draws, int hypotheses) {
        if (draws < 1 || draws > 1000000 || hypotheses < 1 || (long) pairs.size() * draws > 100000000)
            throw new IllegalArgumentException("bootstrap_budget");
        var differences = new ArrayList<Long>();
        var missing = new ArrayList<String>();
        List<@Nullable Double> ratios = new ArrayList<>();
        for (var pair : pairs) {
            var control = pair.control();
            var candidate = pair.candidate();
            if (control == null || candidate == null) {
                missing.add(Objects.requireNonNull(pair.reason()));
                continue;
            }
            differences.add(Math.subtractExact(candidate, control));
            ratios.add(control == 0 ? null : (double) candidate / control);
        }
        int count = differences.size();
        if (count == 0) return new PairedEffect(List.of(), List.of(), List.copyOf(missing), null,
                null, null, false, seed, draws, hypotheses);
        var sample = differences.stream().mapToLong(Long::longValue).sorted().toArray();
        long median = sample[(count - 1) / 2];
        long[] bootstrap = new long[draws];
        long state = seed;
        for (int i = 0; i < draws; i++) {
            for (int j = 0; j < count; j++) {
                state += 0x9e3779b97f4a7c15L;
                long z = (state ^ (state >>> 30)) * 0xbf58476d1ce4e5b9L;
                z = (z ^ (z >>> 27)) * 0x94d049bb133111ebL;
                z ^= z >>> 31;
                sample[j] = differences.get((int) (((z >>> 32) * count) >>> 32));
            }
            Arrays.sort(sample);
            bootstrap[i] = sample[(count - 1) / 2];
        }
        Arrays.sort(bootstrap);
        return new PairedEffect(List.copyOf(differences), Collections.unmodifiableList(ratios), List.copyOf(missing),
                median, bounds(bootstrap, 1), bounds(bootstrap, hypotheses), count >= 10, seed, draws, hypotheses);
    }
}
