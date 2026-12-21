package org.kohmar.web.experiment.domain;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.SplittableRandom;
import java.util.function.Function;
import org.kohmar.web.experiment.domain.Study.Rejected;

public record StudyMatrix(List<Variant> variants, List<Exclusion> excluded, List<Trial> order, long messages,
                          long seconds, long bytes) {
    public record Factors(List<String> transports, List<Integer> sizes, List<Integer> rates, List<Integer> devices) {}
    public record Schedule(int warmup, int measure, int drain, int cooldown, int repetitions, long orderSeed) {}
    public record Limits(int runs, long messages, long bytes) {}
    public record Variant(String transport, int size, int rate, int devices) {}
    public record Exclusion(Variant variant, String reason) {}
    public record Trial(Variant variant, int repeat) {}

    private static void distinct(List<?> values, String field) {
        if (values.isEmpty() || new HashSet<>(values).size() != values.size()) throw new Rejected("invalid", field);
    }

    private static void validate(Factors f, Schedule t, boolean idle) {
        distinct(f.transports(), "variants");
        distinct(f.sizes(), "payload_bytes");
        distinct(f.rates(), "rate_per_second");
        distinct(f.devices(), "devices");
        if (f.sizes().stream().anyMatch(i -> i < 0) || (idle ? !f.rates().equals(List.of(0)) : f.rates().stream().anyMatch(i -> i <= 0))
                || f.devices().stream().anyMatch(i -> i <= 0)) throw new Rejected("invalid", "workload");
        if (t.repetitions() <= 0 || t.measure() <= 0 || t.warmup() < 0 || t.drain() < 0 || t.cooldown() < 0)
            throw new Rejected("invalid", "timing");
    }

    public static StudyMatrix plan(Factors factors, Schedule time, Limits limits, Function<Variant, String> exclusion) {
        return plan(factors, time, limits, false, exclusion);
    }

    public static StudyMatrix plan(Factors factors, Schedule time, Limits limits, boolean idle,
                                   Function<Variant, String> exclusion) {
        return plan(factors, time, limits, idle, true, exclusion);
    }

    public static StudyMatrix plan(Factors factors, Schedule time, Limits limits, boolean idle, boolean ratePerDevice,
                                   Function<Variant, String> exclusion) {
        validate(factors, time, idle);
        try {
            return expand(factors, time, limits, ratePerDevice, exclusion);
        } catch (ArithmeticException overflow) {
            throw new Rejected("quota", "workload");
        }
    }

    private static void appendBlock(List<Trial> order, List<Variant> block, int repetitions, SplittableRandom random) {
        for (int repeat = 0; repeat < repetitions; repeat++) {
            var paired = new ArrayList<>(block);
            for (int i = paired.size() - 1; i > 0; --i) Collections.swap(paired, i, random.nextInt(i + 1));
            for (var item : paired) order.add(new Trial(item, repeat));
        }
    }

    public static StudyMatrix codecs(List<String> codecs, List<Integer> sizes, int repetitions, long orderSeed,
                                     int limit, long space) {
        distinct(codecs, "variants");
        distinct(sizes, "payload_bytes");
        if (repetitions <= 0 || (long) codecs.size() * sizes.size() > limit / repetitions)
            throw new Rejected("quota", "repetitions");
        var variants = new ArrayList<Variant>();
        var order = new ArrayList<Trial>();
        var random = new SplittableRandom(orderSeed);
        for (int size : sizes) {
            // Codec trials have neither an arrival rate nor a device.
            var group = codecs.stream().map(id -> new Variant(id, size, 0, 0)).toList();
            variants.addAll(group);
            appendBlock(order, group, repetitions, random);
        }
        long bytes = (long) order.size() * Study.MAX_ATTEMPTS * (4 << 20);
        if (bytes > space) throw new Rejected("quota", "bytes");
        return new StudyMatrix(List.copyOf(variants), List.of(), List.copyOf(order), order.size(), 2L * order.size(), bytes);
    }

    private static StudyMatrix expand(Factors f, Schedule t, Limits limits, boolean ratePerDevice,
                                      Function<Variant, String> exclusion) {
        long dimensions = Math.multiplyExact((long) f.sizes().size() * f.rates().size(),
                (long) f.devices().size() * f.transports().size());
        if (Math.multiplyExact(dimensions, t.repetitions()) > limits.runs())
            throw new Rejected("quota", "repetitions");
        var variants = new ArrayList<Variant>();
        var excluded = new ArrayList<Exclusion>();
        var order = new ArrayList<Trial>();
        var random = new SplittableRandom(t.orderSeed());
        long messages = 0;
        for (int size : f.sizes()) for (int rate : f.rates()) for (int devices : f.devices()) {
            var block = new ArrayList<Variant>();
            for (String transport : f.transports()) {
                var item = new Variant(transport, size, rate, devices);
                String reason = exclusion.apply(item);
                if (reason.isEmpty()) block.add(item);
                else excluded.add(new Exclusion(item, reason));
            }
            variants.addAll(block);
            long count = Math.multiplyExact((long) rate * t.measure(), ratePerDevice ? devices : 1);
            messages = Math.addExact(messages, Math.multiplyExact(count, (long) t.repetitions() * block.size()));
            if (messages > limits.messages()) throw new Rejected("quota", "messages");
            appendBlock(order, block, t.repetitions(), random);
        }
        if (variants.isEmpty()) throw new Rejected("invalid", "variants");
        long seconds = Math.multiplyExact((long) t.warmup() + t.measure() + t.drain() + t.cooldown(), order.size());
        long attemptBytes = Math.addExact((long) order.size() << 21, Math.multiplyExact(messages, 4096L));
        long bytes = Math.multiplyExact(attemptBytes, Study.MAX_ATTEMPTS);
        if (bytes > limits.bytes()) throw new Rejected("quota", "bytes");
        return new StudyMatrix(List.copyOf(variants), List.copyOf(excluded), List.copyOf(order), messages, seconds, bytes);
    }
}
