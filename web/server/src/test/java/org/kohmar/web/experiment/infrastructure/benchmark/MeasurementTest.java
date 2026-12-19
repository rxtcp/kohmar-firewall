package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.stream.LongStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.kohmar.web.experiment.domain.measurement.Distribution;
import org.kohmar.web.experiment.domain.measurement.Measurements;
import org.kohmar.web.experiment.domain.measurement.PairedEffect;
import org.kohmar.web.experiment.infrastructure.filesystem.ObservationLog;
import tools.jackson.databind.ObjectMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.within;

class MeasurementTest {
    private static final Path ROOT = Path.of("../../contracts/benchmark/v1");
    private static final Path OUTPUT = Path.of("build/measurements");
    private static final ObjectMapper JSON = new ObjectMapper();

    @Test
    void nearestRanksAndTailSupportDoNotInventMissingNumbers() {
        var series = Distribution.of(LongStream.rangeClosed(1, 1000).toArray());
        assertThat(series.p50()).isEqualTo(500);
        assertThat(series.p95()).isEqualTo(950);
        assertThat(series.p99()).isEqualTo(990);
        assertThat(series.p999()).isEqualTo(999);
        assertThat(series.smallTail()).containsExactly("p999");
        assertThat(series.sampleSd()).isCloseTo(Math.sqrt(1000 * 1001.0 / 12), within(1e-9));
        assertThat(Distribution.of(7, 7, 7).sampleSd()).isZero();
        assertThat(Distribution.of(1).sampleSd()).isNull();
        assertThat(Distribution.of().p50()).isNull();
    }

    private static Contract contract() throws IOException {
        return new Contract(Files.readAllBytes(ROOT.resolve("schema.json")));
    }

    @Test
    void fixedTraceBalancesUniqueIdsAndKeepsAttemptsAndClocksSeparate() throws IOException {
        var report = Analysis.read(contract(), ROOT.resolve("metrics/events.jsonl"), 100, 10000, 500, true, 0);
        assertThat(report.planned()).isEqualTo(100);
        assertThat(report.submitted()).isEqualTo(98);
        assertThat(report.delivered()).isEqualTo(95);
        assertThat(report.acknowledged()).isEqualTo(93);
        assertThat(report.unsent()).isEqualTo(2);
        assertThat(report.notDelivered()).isEqualTo(3);
        assertThat(report.unconfirmed()).isEqualTo(2);
        assertThat(report.duplicates()).isEqualTo(2);
        assertThat(report.lossPercent()).isCloseTo(100.0 * 3 / 98, within(1e-10));
        assertThat(report.oneWay().count()).isZero();
        assertThat(report.oneWayReason()).isEqualTo("incompatible_clocks");
        assertThat(report.rtt().count()).isEqualTo(92);
        assertThat(report.late()).isEqualTo(1);
        assertThat(report.duringDrain()).isEqualTo(1);
        assertThat(report.processing().max()).isEqualTo(500);
        assertThat(report.generatorLag().max()).isEqualTo(60);
        assertThat(report.brokerAcks()).isEqualTo(1);
        assertThat(report.framedBytes()).isEqualTo(9800);
        assertThat(report.unmatched()).isEqualTo(3);
        assertThat(report.valid()).isTrue();
        Files.createDirectories(OUTPUT);
        Files.write(OUTPUT.resolve("report.json"), Analysis.encode(report));
    }

    @Test
    void noLoadMissingReceiverAndCollectorOverflowAreNotZeroLoss(@TempDir Path temp) throws IOException {
        var empty = Files.createFile(temp.resolve("empty"));
        var result = Analysis.read(contract(), empty, 0, 1000, 0, true, 0);
        assertThat(result.lossPercent()).isNull();
        assertThat(result.lossReason()).isEqualTo("no_submissions");
        var missing = Analysis.read(contract(), ROOT.resolve("metrics/events.jsonl"), 100, 10000, 500, false, 0);
        assertThat(missing.lossPercent()).isNull();
        assertThat(missing.delivered()).isNull();
        var lost = Analysis.read(contract(), ROOT.resolve("metrics/events.jsonl"), 100, 10000, 500, true, 1);
        assertThat(lost.valid()).isFalse();
        assertThat(lost.lossReason()).isEqualTo("incomplete_journal");
        assertThat(lost.notDelivered()).isNull();
    }

    @Test
    void repeatPairsRetainMissingAndZeroControlsAndResampleReproducibly() throws IOException {
        var pairs = Arrays.asList(JSON.readValue(Files.readAllBytes(ROOT.resolve("metrics/pairs.json")), PairedEffect.Pair[].class));
        var comparison = PairedEffect.compare(pairs, 1701, 100000, 2);
        assertThat(comparison).isEqualTo(PairedEffect.compare(pairs, 1701, 100000, 2));
        assertThat(comparison.differences()).hasSize(10);
        assertThat(comparison.ratios().getFirst()).isNull();
        assertThat(comparison.missing()).containsExactly("timeout");
        assertThat(comparison.median()).isEqualTo(-2);
        assertThat(PairedEffect.compare(List.of(pairs.getFirst()), 1701, 1000, 1).sufficient()).isFalse();
        Files.createDirectories(OUTPUT);
        Files.write(OUTPUT.resolve("comparison.json"), Analysis.encode(comparison));
    }

    @Test
    void blocksRotateAndOversizedRecordsAreCounted(@TempDir Path temp) throws Exception {
        byte[] line = Files.readAllLines(ROOT.resolve("metrics/events.jsonl")).getFirst()
                .getBytes(java.nio.charset.StandardCharsets.UTF_8);
        var journal = new ObservationLog(temp, 4, line.length + 1);
        try (journal) {
            assertThat(journal.offer(line)).isTrue();
            assertThat(journal.offer(line)).isTrue();
            assertThat(journal.offer(new byte[line.length + 2])).isFalse();
        }
        assertThat(journal.missing()).isEqualTo(1);
        assertThat(journal.blocks()).hasSize(2);
        for (var block : journal.blocks())
            assertThat(Files.readAllLines(temp.resolve(block.name()))).hasSize(1);
    }

    @Test
    void mixedAttemptsAndMismatchedReceiptsAreNotSilentlyJoined(@TempDir Path temp) throws IOException {
        var lines = Files.readAllLines(ROOT.resolve("metrics/events.jsonl"));
        var sender = contract().read("observation", lines.get(2).getBytes(java.nio.charset.StandardCharsets.UTF_8));
        var receiver = contract().read("observation", lines.get(3).getBytes(java.nio.charset.StandardCharsets.UTF_8));
        var block = temp.resolve("rows");
        receiver.put("clock_id", sender.path("clock_id").asText()).put("received_ns", "2").put("handled_ns", "3");
        Files.writeString(block, sender.toString() + "\n" + receiver.toString() + "\n");
        var shared = new Measurements(1, 3, 0, true, Set.of(sender.path("clock_id").asText()));
        var result = Analysis.read(contract(), List.of(block), shared, 0);
        assertThat(result.oneWay().p50()).isEqualTo(1);
        assertThat(result.duringDrain()).isEqualTo(1);
        assertThat(result.usefulRate()).isZero();
        var withoutDrain = Analysis.read(contract(), block, 1, 2, 0, true, 0);
        assertThat(withoutDrain.acknowledged()).isZero();
        assertThat(withoutDrain.unconfirmed()).isEqualTo(1);
        receiver.put("correlation_id", "wrong");
        Files.writeString(block, sender.toString() + "\n" + receiver.toString() + "\n");
        var conflict = Analysis.read(contract(), block, 1, 3, 1, true, 0);
        assertThat(conflict.valid()).isFalse();
        assertThat(conflict.conflicts()).isPositive();
        assertThat(conflict.lossPercent()).isNull();
        receiver.put("attempt_id", "01900000-0000-7000-8000-000000000022");
        Files.writeString(block, sender.toString() + "\n" + receiver.toString() + "\n");
        assertThatThrownBy(() -> Analysis.read(contract(), block, 1, 3, 1, true, 0))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("mixed_attempts");
    }

    @Test
    void deletedBlockInvalidatesLossAndWriterNeverOverwrites(@TempDir Path temp) throws IOException {
        var line = Files.readAllLines(ROOT.resolve("metrics/events.jsonl")).get(2)
                .getBytes(java.nio.charset.StandardCharsets.UTF_8);
        var log = new ObservationLog(temp, 1, 2048);
        try (log) {
            assertThat(log.offer(line)).isTrue();
        }
        var block = log.blocks().getFirst();
        assertThat(block.intact(temp)).isTrue();
        var another = new ObservationLog(temp, 1, 2048);
        another.offer(line);
        assertThatThrownBy(another::close).isInstanceOf(IOException.class);
        assertThat(another.missing()).isOne();
        var intact = Analysis.readJournal(contract(), temp, log.blocks(),
                new Measurements(1, 10, 0, false, Set.of()), log.missing());
        assertThat(intact.missing()).isZero();
        assertThat(intact.submitted()).isOne();
        byte[] corrupt = Files.readAllBytes(temp.resolve(block.name()));
        corrupt[0] = 0;
        Files.write(temp.resolve(block.name()), corrupt);
        assertThat(block.intact(temp)).isFalse();
        Files.delete(temp.resolve(block.name()));
        assertThat(block.intact(temp)).isFalse();
        var report = Analysis.readJournal(contract(), temp, log.blocks(),
                new Measurements(1, 10, 0, true, Set.of()), log.missing());
        assertThat(report.missing()).isOne();
        assertThat(report.valid()).isFalse();
        assertThat(report.unsent()).isNull();
        assertThat(report.lossPercent()).isNull();
    }

    @Test
    void controlAlternatesCollectorAndBypassOnIdenticalInputs(@TempDir Path temp) throws IOException {
        byte[][] lines = Files.readAllLines(ROOT.resolve("metrics/events.jsonl")).stream()
                .map(s -> s.getBytes(java.nio.charset.StandardCharsets.UTF_8)).toArray(byte[][]::new);
        var results = Calibration.run(temp, lines, 10, 20);
        assertThat(results.trials()).hasSize(20);
        assertThat(results.resolutionNs()).isPositive();
        for (var trial : results.trials()) {
            assertThat(trial.rows()).isEqualTo(lines.length * 20);
            assertThat(trial.missing()).isZero();
            assertThat(trial.totalNs()).isGreaterThanOrEqualTo(trial.loopNs());
            assertThat(trial.checksum()).isEqualTo(results.trials().getFirst().checksum());
        }
        Files.createDirectories(OUTPUT);
        Files.write(OUTPUT.resolve("calibration.json"), Analysis.encode(results));
    }

    @Test
    void retriesUseFirstSubmissionAndKeepTheirOwnFrameBytes(@TempDir Path temp) throws IOException {
        var lines = Files.readAllLines(ROOT.resolve("metrics/events.jsonl"));
        var sender = contract().read("observation", lines.get(2).getBytes(java.nio.charset.StandardCharsets.UTF_8));
        var retry = sender.deepCopy().put("send_index", 1).put("submitted_ns", "4").put("ack_received_ns", "7");
        sender.remove("ack_received_ns");
        sender.put("outcome", "timeout").put("ack_level", "none").put("reason_code", "deadline");
        var receiver = contract().read("observation", lines.get(3).getBytes(java.nio.charset.StandardCharsets.UTF_8));
        receiver.put("send_index", 1).put("out_of_order", true);
        var block = Files.writeString(temp.resolve("rows"), sender + "\n" + retry + "\n" + receiver + "\n");
        var result = Analysis.read(contract(), block, 1, 10, 0, true, 0);
        assertThat(result.valid()).isTrue();
        assertThat(result.transmissions()).isEqualTo(2);
        assertThat(result.submitted()).isEqualTo(1);
        assertThat(result.acknowledged()).isEqualTo(1);
        assertThat(result.timeouts()).isEqualTo(1);
        assertThat(result.reordered()).isEqualTo(1);
        assertThat(result.rtt().p50()).isEqualTo(6);
        assertThat(result.framedBytes()).isEqualTo(400);
    }

    @Test
    void handlerDoesNotProveCommitOrObservedEffect() throws IOException {
        var metrics = new Measurements(100, 10000, 500, true, Set.of(), Measurements.Ack.EFFECT);
        var report = Analysis.read(contract(), List.of(ROOT.resolve("metrics/events.jsonl")), metrics, 0);
        assertThat(report.ackLevel()).isEqualTo("effect");
        assertThat(report.acknowledged()).isZero();
        assertThat(report.unconfirmed()).isEqualTo(95);
        assertThat(report.rtt().mean()).isNull();
        assertThat(report.plannedBytesPerSecond()).isEqualTo(640000000.0);
        assertThat(report.submittedBytesPerSecond()).isEqualTo(627200000.0);
    }
}
