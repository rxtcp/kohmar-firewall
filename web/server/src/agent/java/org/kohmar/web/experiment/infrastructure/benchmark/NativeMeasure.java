package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HexFormat;
import java.util.concurrent.TimeUnit;
import org.kohmar.web.experiment.infrastructure.filesystem.ObservationLog;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

public final class NativeMeasure implements AutoCloseable {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final int ABI = 1;
    private static final int BATCH = 4;
    private final Inputs.Sample sample;
    private final NativeCalls calls;
    private final String adapter;
    private final String attempt;
    private final int generation;
    private final long warmup;
    private final long measure;
    private final long cooldown;
    private final ByteBuffer direct;
    private final ByteBuffer result = ByteBuffer.allocateDirect(BATCH * Long.BYTES).order(ByteOrder.LITTLE_ENDIAN);
    private final Thread worker;
    private final String fault;
    private volatile String phase = "ready";
    private volatile int completed;
    private boolean closed;

    public static void probe(String adapter, Path library) throws IOException {
        var calls = NativeCalls.open(adapter, library);
        try (calls) {
            check(calls);
            if (adapter.equals("T11")) checkJnaBounds(calls);
        }
        if (adapter.equals("T11")) {
            try {
                calls.empty(ABI);
                throw new IllegalStateException("native_call_after_close");
            } catch (IOException expected) {
                if (!"native_closed".equals(expected.getMessage())) throw expected;
            }
        }
    }

    private static void checkJnaBounds(NativeCalls calls) throws IOException {
        var bytes = new byte[65536];
        java.util.Arrays.fill(bytes, (byte) 255);
        var output = ByteBuffer.allocateDirect(Long.BYTES).order(ByteOrder.LITTLE_ENDIAN);
        byte[] text = "Ж🙂".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        long sum = 0;
        for (byte value : text) sum += Byte.toUnsignedInt(value);
        if (calls.array(ABI, bytes, 0, bytes.length, output, 0) != 0 || output.getLong(0) != 65536L * 255
                || calls.array(ABI, bytes, 0, bytes.length + 1, output, 0) != 2
                || calls.array(ABI, text, 0, text.length, output.asReadOnlyBuffer(), 0) != 3
                || calls.array(ABI, text, 0, text.length, output, 0) != 0 || output.getLong(0) != sum)
            throw new IOException("jna_vector");
    }

    private static void check(NativeCalls calls) throws IOException {
        if (calls.abi() != ABI) throw new IOException("native_abi");
        if (calls instanceof ForeignCalls foreign) foreign.verifyClosedSegment();
        var direct = ByteBuffer.allocateDirect(16).order(ByteOrder.LITTLE_ENDIAN);
        direct.put(0, (byte) 0xff).put(1, (byte) 1);
        direct.put(2, (byte) 0xfe);
        var out = ByteBuffer.allocateDirect(16).order(ByteOrder.LITTLE_ENDIAN);
        if (calls.empty(ABI) != 0 || calls.empty(ABI + 1) != 1
                || calls.array(ABI, new byte[]{-1, 1}, 0, 2, out, 0) != 0 || out.getLong(0) != 256
                || calls.buffer(ABI, direct, 0, 2, 1, out, 8) != 0 || out.getLong(8) != 256
                || calls.buffer(ABI, direct, 1, 2, 1, out, 3) != 0 || out.getLong(3) != 255
                || calls.array(ABI, new byte[0], 0, 0, out, 0) != 0 || out.getLong(0) != 0
                || calls.buffer(ABI, direct, 15, 2, 1, out, 0) != 2
                || calls.array(ABI, new byte[0], 0, 0, out, 9) != 3
                || calls.array(ABI + 1, new byte[0], 0, 0, out, 0) != 1)
            throw new IOException("native_vector");
    }

    public NativeMeasure(String attempt, int generation, JsonNode config, Path library) throws IOException {
        this.attempt = attempt;
        this.generation = generation;
        var contract = new Contract(Files.readAllBytes(Path.of("schema.json")));
        var manifest = contract.read("manifest", Contract.canonical(config.path("manifest")));
        var request = manifest.path("request");
        var run = manifest.path("runs").path(config.path("repeat").asInt(-1));
        adapter = request.path("variants").path(0).path("adapter").asText();
        if (!attempt.equals(run.path("attempt_id").asText()) || generation != config.path("generation").asInt()
                || !adapter.equals(config.path("adapter").asText()))
            throw new IOException("native_identity");
        var load = request.path("workload");
        var timing = request.path("timing");
        sample = new Inputs.Sample(Long.parseUnsignedLong(load.path("seed").asText()), run.path("repeat_index").asInt(),
                "bytes", load.path("payload_bytes").path(0).asInt(), run.path("count").asInt(),
                load.path("rate_per_second").path(0).asInt());
        if (!sample.inputsHash().equals(run.path("inputs_sha256").asText())) throw new IOException("input_hash");
        warmup = TimeUnit.SECONDS.toNanos(timing.path("warmup_s").asLong());
        measure = TimeUnit.SECONDS.toNanos(timing.path("measure_s").asLong());
        cooldown = TimeUnit.SECONDS.toNanos(timing.path("cooldown_s").asLong());
        direct = ByteBuffer.allocateDirect(Math.max(1, BATCH * sample.size()));
        fault = config.path("test_fault").asText("none");
        calls = NativeCalls.open(adapter, library);
        try {
            check(calls);
        } catch (IOException | RuntimeException failure) {
            calls.close();
            throw failure;
        }
        worker = Thread.ofPlatform().daemon().name("benchmark-native").unstarted(this::run);
    }

    public String adapter() { return adapter; }

    public String apply(String verb, String parameter) throws IOException {
        return switch (verb) {
            case "link" -> parameter.startsWith("0:") ? "ready" : "reject";
            case "start" -> {
                if (worker.getState() != Thread.State.NEW) yield "reject";
                phase = "warming_up";
                worker.start();
                yield "running";
            }
            case "status" -> phase;
            case "progress" -> completed + " 0";
            case "drain" -> phase.equals("complete") ? "drained" : "reject";
            case "report" -> phase.equals("complete") ? "written" : "reject";
            case "stop" -> {
                close();
                yield "stopped";
            }
            default -> "reject";
        };
    }

    private byte[] input(int index) {
        return HexFormat.of().parseHex(sample.at(index).path("body").path("hex").asText());
    }

    private static long cpu() {
        var bean = ManagementFactory.getThreadMXBean();
        return bean.isCurrentThreadCpuTimeSupported() ? bean.getCurrentThreadCpuTime() : -1;
    }

    private void row(ObservationLog log, String mode, int index, int elements, int width, long prep,
                     long begin, long cpuBegin, int status, int copied) throws IOException {
        long duration = System.nanoTime() - begin;
        long cpuEnd = cpu();
        var row = JSON.createObjectNode().put("attempt_id", attempt).put("generation", generation)
                .put("mode", mode).put("index", index).put("elements", elements).put("input_bytes", width * elements)
                .put("abi", ABI).put("status", status).put("duration_ns", Long.toString(duration))
                .put("preparation_ns", Long.toString(prep)).put("copied_bytes", copied).put("ack", "local");
        if (cpuBegin >= 0 && cpuEnd >= cpuBegin) row.put("thread_cpu_ns", Long.toString(cpuEnd - cpuBegin));
        var results = row.putArray("results");
        if (status == 0 && !mode.equals("empty"))
            for (int i = 0; i < elements; i++) results.add(Long.toUnsignedString(result.getLong(i * Long.BYTES)));
        log.offer(JSON.writeValueAsBytes(row));
        if (status != 0) throw new IOException("native_status");
    }

    private void one(ObservationLog log, int index, byte[] bytes) throws IOException {
        long cpuBegin = cpu();
        long begin = System.nanoTime();
        int status = calls.empty(ABI);
        row(log, "empty", index, 1, 0, 0, begin, cpuBegin, status, 0);
        cpuBegin = cpu();
        begin = System.nanoTime();
        status = calls.array(ABI, bytes, 0, bytes.length, result, 0);
        row(log, "array", index, 1, bytes.length, 0, begin, cpuBegin, status, bytes.length);
        long prep = System.nanoTime();
        direct.put(0, bytes);
        prep = System.nanoTime() - prep;
        cpuBegin = cpu();
        begin = System.nanoTime();
        status = calls.buffer(ABI, direct, 0, bytes.length, 1, result, 0);
        row(log, "buffer", index, 1, bytes.length, prep, begin, cpuBegin, status, 0);
    }

    private void batch(ObservationLog log, int start, int count) throws IOException {
        long prep = System.nanoTime();
        for (int i = 0; i < count; i++) direct.put(i * sample.size(), input(start + i));
        prep = System.nanoTime() - prep;
        long cpuBegin = cpu();
        long begin = System.nanoTime();
        int status = calls.buffer(ABI, direct, 0, sample.size(), count, result, 0);
        row(log, "batch", start, count, sample.size(), prep, begin, cpuBegin, status, 0);
    }

    private void run() {
        final long origin = System.nanoTime() + warmup;
        ObservationLog log;
        try {
            log = new ObservationLog(Path.of("."), 512, 262144);
        } catch (IOException failure) {
            phase = "failed_output";
            return;
        }
        try (log) {
            byte[] first = input(0);
            while (System.nanoTime() < origin && !Thread.currentThread().isInterrupted()) {
                calls.empty(ABI);
                calls.array(ABI, first, 0, first.length, result, 0);
                calls.buffer(ABI, direct, 0, first.length, 1, result, 0);
                TimeUnit.MILLISECONDS.sleep(1);
            }
            phase = "measuring";
            if (fault.equals("crash")) {
                TimeUnit.MILLISECONDS.sleep(500);
                calls.crashFixture();
            }
            for (int i = 0; i < sample.count(); i++) {
                TimeUnit.NANOSECONDS.sleep(origin + i * 1_000_000_000L / sample.rate() - System.nanoTime());
                if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
                one(log, i, input(i));
                if ((i + 1) % BATCH == 0 || i + 1 == sample.count()) {
                    int count = 1 + i % BATCH;
                    batch(log, i + 1 - count, count);
                }
                completed = i + 1;
            }
            TimeUnit.NANOSECONDS.sleep(origin + measure - System.nanoTime());
            phase = "draining";
            TimeUnit.NANOSECONDS.sleep(cooldown);
        } catch (InterruptedException stopped) {
            Thread.currentThread().interrupt();
            phase = "cancelled";
        } catch (RuntimeException | IOException failure) {
            phase = "failed_native";
        } finally {
            try {
                var index = JSON.createObjectNode().put("missing", Long.toString(log.missing()))
                        .put("complete", phase.equals("draining")).put("completed", completed);
                index.set("blocks", JSON.valueToTree(log.blocks()));
                var heap = ManagementFactory.getMemoryMXBean().getHeapMemoryUsage();
                index.putObject("runtime").put("scope", "agent_jvm").put("heap_bytes", Long.toString(heap.getUsed()))
                        .put("gc_ms", Long.toString(ManagementFactory.getGarbageCollectorMXBeans().stream()
                                .mapToLong(bean -> Math.max(0, bean.getCollectionTime())).sum()));
                Files.write(Path.of("index.json"), JSON.writeValueAsBytes(index));
                if (phase.equals("draining")) phase = "complete";
            } catch (IOException failure) {
                phase = "failed_output";
            }
        }
    }

    @Override public void close() throws IOException {
        if (closed) return;
        worker.interrupt();
        try {
            worker.join(1000);
        } catch (InterruptedException stopped) {
            Thread.currentThread().interrupt();
            throw new IOException("interrupted", stopped);
        }
        if (worker.isAlive()) throw new IOException("native_running");
        calls.close();
        closed = true;
    }
}
