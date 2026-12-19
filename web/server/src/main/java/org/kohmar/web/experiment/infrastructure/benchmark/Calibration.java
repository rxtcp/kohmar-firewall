package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.CRC32;
import org.kohmar.web.experiment.infrastructure.filesystem.ObservationLog;

public final class Calibration {
    private static volatile Runnable empty = () -> {};
    private static final int CLOCK_READS = 100000;

    public record Trial(boolean collecting, int rows, long checksum, long loopNs, long totalNs, long missing) {}
    public record Result(String clockId, String sessionId, String type, long resolutionNs,
                         double timerNs, double emptyNs, List<Trial> trials) {}

    private Calibration() {}

    public static Result run(Path directory, byte[][] lines, int pairs, int iterations) throws IOException {
        int count = Math.multiplyExact(iterations, lines.length);
        if (pairs <= 0 || count <= 0 || count > 100000) throw new IllegalArgumentException("calibration_size");
        var trials = new ArrayList<Trial>();
        for (int pair = -2; pair < pairs; pair++) {
            for (int k = 0; k < 2; k++) {
                boolean collecting = (pair & 1) == k;
                var root = directory.resolve("pair-" + pair);
                var result = trial(root, lines, count, collecting);
                if (pair >= 0) trials.add(result);
            }
        }
        long step = Long.MAX_VALUE;
        long last = System.nanoTime();
        for (int i = 0; i < CLOCK_READS; i++) {
            long now = System.nanoTime();
            if (now > last) step = Math.min(step, now - last);
            last = now;
        }
        if (step == Long.MAX_VALUE) throw new IllegalStateException("clock_stalled");
        long start = System.nanoTime();
        for (int i = 0; i < CLOCK_READS; i++) System.nanoTime();
        long stop = System.nanoTime();
        for (int i = 0; i < CLOCK_READS; i++) empty.run();
        long end = System.nanoTime();
        return new Result("java-1-nano", "java-1", "System.nanoTime", step,
                (double) (stop - start) / CLOCK_READS, (double) (end - stop) / CLOCK_READS, List.copyOf(trials));
    }

    private static Trial trial(Path root, byte[][] lines, int count, boolean collecting) throws IOException {
        var crc = new CRC32();
        long start = System.nanoTime();
        long loop;
        var log = collecting ? new ObservationLog(root, count, 262144) : null;
        try (log) {
            long before = System.nanoTime();
            for (int i = 0; i < count; i++) {
                byte[] line = lines[i % lines.length];
                crc.update(line);
                if (log != null) log.offer(line);
            }
            loop = System.nanoTime() - before;
        }
        long total = System.nanoTime() - start;
        return new Trial(collecting, count, crc.getValue(), loop, total, log == null ? 0 : log.missing());
    }
}
