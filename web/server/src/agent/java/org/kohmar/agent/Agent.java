package org.kohmar.agent;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;
import org.jspecify.annotations.Nullable;
import org.kohmar.web.experiment.infrastructure.benchmark.CodecTool;
import org.kohmar.web.experiment.infrastructure.benchmark.PollServer;
import org.kohmar.web.experiment.infrastructure.benchmark.NativeMeasure;
import org.kohmar.web.experiment.infrastructure.benchmark.NativeProfiles;

public final class Agent {
    private final String prefix;
    private final Echo echo;
    private final @Nullable PollServer poll;
    private final @Nullable NativeMeasure nativeMeasure;
    private int sequence;
    private String previous = "";
    private String reply = "";
    private String state = "prepared";

    private Agent(String prefix, Echo echo, @Nullable PollServer poll, @Nullable NativeMeasure nativeMeasure) {
        this.prefix = prefix;
        this.echo = echo;
        this.poll = poll;
        this.nativeMeasure = nativeMeasure;
    }

    private String apply(String command, String parameter, String key) throws IOException {
        if (nativeMeasure != null) {
            String reply = nativeMeasure.apply(command, parameter);
            if (reply.equals("stopped")) state = reply;
            return reply;
        }
        switch (command) {
            case "status" -> { return poll != null && poll.failed() ? "failed" : state; }
            case "gc" -> {
                if (poll == null) return "reject";
                long collections = 0;
                long duration = 0;
                for (var collector : java.lang.management.ManagementFactory.getGarbageCollectorMXBeans()) {
                    collections += Math.max(0, collector.getCollectionCount());
                    duration += Math.max(0, collector.getCollectionTime());
                }
                return collections + " " + duration;
            }
            case "stop" -> state = "stopped";
            case "drop" -> {
                if (poll != null) poll.close();
                echo.close();
                state = "disconnected";
            }
            case "link" -> {
                if (!state.equals("prepared")) return "reject";
                if (poll == null) echo.link(parameter);
                else if (!parameter.startsWith(poll.port() + ":")) return "reject";
                state = "ready";
            }
            case "start" -> {
                if (!state.equals("ready")) return "reject";
                if (poll != null) poll.start();
                state = "running";
            }
            case "warm", "sample" -> {
                if (state.equals("disconnected")) return state;
                if (!state.equals(command.equals("warm") ? "running" : "measuring")) return "reject";
                echo.exchange(key);
            }
            case "reset" -> {
                if (!state.equals("running")) return "reject";
                echo.reset();
                state = "measuring";
            }
            case "drain" -> {
                if (!state.equals(poll == null ? "measuring" : "running")) return "reject";
                state = "drained";
            }
            case "report" -> {
                if (!state.equals("drained")) return "reject";
                state = "finished";
                if (poll == null) return echo.report();
                poll.close();
                return poll.failed() ? "failed" : "written";
            }
            default -> { return "reject"; }
        }
        return state;
    }

    private String respond(String request) throws IOException {
        if (request.equals(previous) && sequence != 0) return reply;
        String key = prefix + (sequence + 1) + " ";
        if (!request.startsWith(key)) return "reject";
        var parts = request.substring(key.length()).split(" ", 2);
        if (parts.length != 2) return "reject";
        String value;
        try {
            value = apply(parts[0], parts[1], key);
        } catch (IOException lost) {
            echo.close();
            state = "disconnected";
            value = state;
        }
        if (value.equals("reject")) return value;
        sequence++;
        previous = request;
        reply = key + value;
        return reply;
    }

    private static long resolution() {
        long step = Long.MAX_VALUE;
        long last = System.nanoTime();
        for (int i = 0; i < 10000; i++) {
            long now = System.nanoTime();
            if (now > last) step = Math.min(step, now - last);
            last = now;
        }
        return step;
    }

    private static void watch(int seconds) {
        Thread.ofPlatform().daemon().start(() -> {
            try {
                TimeUnit.SECONDS.sleep(seconds);
            } catch (InterruptedException stopped) {
                Thread.currentThread().interrupt();
            }
            Runtime.getRuntime().halt(70);
        });
    }

    private static boolean matchesPlan(String digest) throws IOException {
        int limit = 4 * 1024 * 1024;
        try (var input = Files.newInputStream(Path.of("plan.json"))) {
            byte[] data = input.readNBytes(limit + 1);
            return data.length <= limit && digest.equals(Echo.digest(data));
        }
    }

    private static boolean enduranceLease(int lease) {
        var manifest = new tools.jackson.databind.ObjectMapper().readTree(Path.of("plan.json")).path("manifest");
        var scenario = manifest.path("request").path("scenario");
        var duration = scenario.path("duration_profile").asText();
        return scenario.path("id").asText().equals("S10") && (duration.equals("24h") || duration.equals("72h"))
                && manifest.path("plan").path("settings").path("quotas").path("deadline_s").asInt() == lease;
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 2 && args[0].equals("probe")) {
            PollServer.probe(args[1]);
            return;
        }
        if (args.length == 3 && args[0].equals("probe") && args[1].equals("T19")) {
            PollServer.probeQuic(Path.of(args[2]));
            return;
        }
        if (args.length == 3 && args[0].equals("probe") && args[1].equals("T07")) {
            PollServer.probeMapped(Path.of(args[2]));
            return;
        }
        if (args.length == 3 && args[0].equals("probe") && NativeProfiles.supports(args[1])) {
            NativeMeasure.probe(args[1], Path.of(args[2]));
            return;
        }
        if (args.length == 3 && args[0].equals("codec")) {
            CodecTool.main(new String[]{args[1], args[2]});
            return;
        }
        if (args.length != 4 || !args[0].matches("[0-9a-f-]{36}") || !args[1].matches("[1-9][0-9]{0,8}")
                || !matchesPlan(args[2]))
            throw new IllegalArgumentException("identity");
        int lease = Integer.parseInt(args[3]);
        if (lease < 1 || lease > 280000 || (lease > 120 && !enduranceLease(lease)))
            throw new IllegalArgumentException("lease");
        watch(lease);
        String prefix = "1 " + args[0] + " " + args[1] + " " + args[2] + " ";
        try (var echo = new Echo();
             var nativeMeasure = Files.exists(Path.of("native.so")) ? new NativeMeasure(args[0], Integer.parseInt(args[1]),
                     new tools.jackson.databind.ObjectMapper().readTree(Path.of("plan.json")), Path.of("native.so")) : null;
             var poll = nativeMeasure == null && Files.exists(Path.of("schema.json")) ? new PollServer(args[0], Integer.parseInt(args[1])) : null;
             var input = new java.io.BufferedReader(new java.io.InputStreamReader(
                     System.in, java.nio.charset.StandardCharsets.US_ASCII))) {
            var agent = new Agent(prefix, echo, poll, nativeMeasure);
            String capability = nativeMeasure != null ? nativeMeasure.adapter() : poll == null ? "echo" : poll.adapter();
            int port = poll == null ? 0 : poll.port();
            System.out.println(prefix + "0 java 1 " + capability + " " + ProcessHandle.current().pid()
                    + " " + port + " " + resolution());
            for (String line; !agent.state.equals("stopped") && (line = input.readLine()) != null;) {
                if (line.length() > 512) throw new IOException("line_length");
                System.out.println(agent.respond(line));
            }
        }
    }
}
