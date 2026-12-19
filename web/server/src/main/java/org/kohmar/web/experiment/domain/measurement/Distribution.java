package org.kohmar.web.experiment.domain.measurement;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.jspecify.annotations.Nullable;

public record Distribution(int count, @Nullable Long min, @Nullable Long max, @Nullable Double mean,
                           @Nullable Long p50, @Nullable Long p95, @Nullable Long p99, @Nullable Long p999,
                           @Nullable Long iqr, @Nullable Double sampleSd,
                           Map<String, Integer> tailCounts, List<String> smallTail) {
    private static int rank(int count, int permille) {
        return Math.toIntExact((count * (long) permille + 999) / 1000);
    }

    private static long at(long[] sorted, int permille) {
        return sorted[rank(sorted.length, permille) - 1];
    }

    public static Distribution of(long... input) {
        int n = input.length;
        var tails = new LinkedHashMap<String, Integer>();
        var warnings = new ArrayList<String>();
        for (int p : new int[]{500, 950, 990, 999}) {
            String name = "p" + (p == 999 ? p : p / 10);
            int count = n - rank(n, p);
            tails.put(name, count);
            if (count < 10) warnings.add(name);
        }
        if (n == 0) return new Distribution(0, null, null, null, null, null, null, null, null, null,
                Map.copyOf(tails), List.copyOf(warnings));
        long[] sorted = input.clone();
        Arrays.sort(sorted);
        if (sorted[0] < 0) throw new IllegalArgumentException("negative_duration");
        double mean = Arrays.stream(sorted).mapToDouble(x -> x).average().orElseThrow();
        double variance = 0;
        for (long number : sorted) variance += (number - mean) * (number - mean);
        return new Distribution(n, sorted[0], sorted[n - 1], mean, at(sorted, 500), at(sorted, 950),
                at(sorted, 990), at(sorted, 999), at(sorted, 750) - at(sorted, 250),
                n < 2 ? null : Math.sqrt(variance / (n - 1)), Map.copyOf(tails), List.copyOf(warnings));
    }
}
