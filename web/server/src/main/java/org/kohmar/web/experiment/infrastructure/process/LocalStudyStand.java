package org.kohmar.web.experiment.infrastructure.process;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.function.BiConsumer;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import org.kohmar.web.experiment.application.StudyStand;
import org.kohmar.web.experiment.domain.CodecFormat;
import org.kohmar.web.experiment.domain.Transport;
import org.kohmar.web.experiment.domain.Study.Level;
import org.kohmar.web.experiment.domain.Study.Phase;
import org.kohmar.web.experiment.domain.Study.Preview;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import org.kohmar.web.experiment.domain.Study.Work;
import org.kohmar.web.shared.domain.ValuedEnum;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
class LocalStudyStand implements StudyStand {
    private final Path root;
    private final Path build;
    private final boolean enabled;
    private final boolean endurance;
    private final InstalledCodecs codecs;

    LocalStudyStand(@Value("${kohmar.interaction.root:../..}") String root,
                    @Value("${kohmar.interaction.build:}") String directory,
                    @Value("${kohmar.interaction.endurance:false}") boolean endurance) {
        this.root = Path.of(root).toAbsolutePath().normalize();
        enabled = !directory.isBlank();
        this.endurance = endurance;
        build = Path.of(directory).toAbsolutePath().normalize();
        codecs = new InstalledCodecs(build, this.root);
    }

    @Override public boolean available(CodecFormat format) {
        return available() && codecs.available(format);
    }

    @Override public boolean available(Transport transport, boolean nodes) {
        if (!available()) return false;
        if (transport.nativeCall()) return !nodes && nativeAvailable(transport);
        boolean binary = transport.codec().equals("protobuf");
        boolean grpc = transport.grpc();
        boolean mqtt = transport == Transport.MQTT;
        boolean curve = transport == Transport.ZMQ;
        boolean quic = transport == Transport.QUIC;
        boolean rabbit = transport == Transport.RABBIT;
        boolean kafka = transport == Transport.KAFKA;
        boolean nats = transport == Transport.NATS;
        if (grpc && !Files.isRegularFile(root.resolve(transport == Transport.GRPC_UNARY
                ? "contracts/benchmark/v1/codec/service_unary.proto" : "contracts/benchmark/v1/codec/service.proto"))) return false;
        if (nodes) return !mqtt && !curve && !quic && !rabbit && !kafka && !nats && !transport.local() && nodesAvailable(binary, grpc);
        if (mqtt && !Files.isExecutable(build.resolve("mqtt-broker"))) return false;
        if (rabbit && !Files.isExecutable(build.resolve("rabbit-runtime/rabbitmq/sbin/rabbitmq-server"))) return false;
        if (nats && !Files.isExecutable(build.resolve("nats-runtime/bin/nats-server"))) return false;
        if (kafka && !Files.isRegularFile(build.resolve("kafka-runtime/libs/kafka_2.13-4.2.0.jar"))) return false;
        var executable = build.resolve(mqtt ? "benchmark_agent_mqtt" : rabbit ? "benchmark_agent_rabbit"
                : nats ? "benchmark_agent_nats" : kafka ? "benchmark_agent_kafka" : quic ? "benchmark_agent_quic" : curve ? "benchmark_agent_zmq"
                : grpc ? "benchmark_agent_grpc" : binary ? "benchmark_agent_pb" : "benchmark_agent");
        if (!Files.isExecutable(executable)) return false;
        if (binary && !Files.isRegularFile(root.resolve("contracts/benchmark/v1/codec/transport.proto"))) return false;
        try {
            if (!InstalledCodecs.probe(executable.toString(), "probe", transport.value())) return false;
            if (quic) {
                var library = build.resolve("libkohmar_quic.so");
                return Files.isRegularFile(library) && InstalledCodecs.probe("java", "--enable-native-access=ALL-UNNAMED",
                        "-Xmx40m", "-XX:ActiveProcessorCount=2", "-XX:-UsePerfData", "-jar",
                        root.resolve("web/server/build/libs/benchmark-agent.jar").toString(), "probe", transport.value(), library.toString());
            }
            if (transport == Transport.MMAP) {
                var library = build.resolve("libbenchmark_ipc_ring.so");
                return Files.isRegularFile(library) && InstalledCodecs.probe("java", "--enable-native-access=ALL-UNNAMED",
                        "-Xmx40m", "-XX:ActiveProcessorCount=2", "-XX:-UsePerfData", "-jar",
                        root.resolve("web/server/build/libs/benchmark-agent.jar").toString(), "probe", transport.value(), library.toString());
            }
            if (transport == Transport.GRPC_UDS)
                return InstalledCodecs.probe("java", "--enable-native-access=ALL-UNNAMED", "-Xmx40m", "-XX:ActiveProcessorCount=2",
                        "-XX:-UsePerfData", "-Djava.library.path=" + root.resolve("web/server/build/libs/agent-libs/native"),
                        "-jar", root.resolve("web/server/build/libs/benchmark-agent.jar").toString(),
                        "probe", transport.value());
            var agent = root.resolve("web/server/build/libs/benchmark-agent.jar");
            var kafkaAgent = agent.resolveSibling("benchmark-agent-kafka.jar");
            if (kafka && Files.isRegularFile(kafkaAgent)) agent = kafkaAgent;
            return InstalledCodecs.probe("java", "-Xmx40m", "-XX:ActiveProcessorCount=2", "-XX:-UsePerfData",
                    "-jar", agent.toString(), "probe", transport.value());
        } catch (IOException unavailable) {
            return false;
        } catch (InterruptedException stopped) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    private boolean nativeAvailable(Transport transport) {
        var library = build.resolve("libbenchmark_native.so");
        try {
            return Files.isRegularFile(library) && InstalledCodecs.probe("java", "--enable-native-access=ALL-UNNAMED",
                    "-Xmx40m", "-XX:ActiveProcessorCount=2", "-XX:-UsePerfData", "-jar",
                    root.resolve("web/server/build/libs/benchmark-agent.jar").toString(), "probe", transport.value(), library.toString());
        } catch (IOException unavailable) {
            return false;
        } catch (InterruptedException stopped) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    private boolean nodesAvailable(boolean binary, boolean grpc) {
        if (!available() || !Files.exists(build.resolve("nodes/java/control"))
                || !Files.exists(build.resolve("nodes/cpp/control"))) return false;
        var builder = new ProcessBuilder("python3", "-B", "tools/interaction_job.py", build.toString(), grpc ? "probe-grpc" : binary ? "probe-pb" : "probe")
                .directory(root.toFile()).redirectError(ProcessBuilder.Redirect.DISCARD);
        builder.environment().clear();
        try {
            var process = builder.start();
            try {
                return process.waitFor(4, TimeUnit.SECONDS) && process.exitValue() == 0;
            } finally {
                if (process.isAlive()) process.destroyForcibly();
            }
        } catch (IOException unavailable) {
            return false;
        } catch (InterruptedException stopped) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    private static boolean longDuration(JsonNode request) {
        var scenario = request.path("scenario");
        return scenario.path("id").asText().equals("S10")
                && List.of("24h", "72h").contains(scenario.path("duration_profile").asText());
    }

    @Override public boolean available(Preview preview) {
        if (preview.level() != Level.TRANSPORT) return StudyStand.super.available(preview);
        var json = new ObjectMapper();
        var request = json.readTree(preview.request());
        if (longDuration(request) && !endurance) return false;
        boolean nodes = request.path("placement").asText().equals("two_hosts");
        if (network(request) && !networkAvailable()) return false;
        var choices = preview.matrix().excluded().isEmpty() ? request.path("variants").valueStream()
                : preview.units().stream().map(unit -> json.readTree(unit.manifest()).path("request").path("variants").path(0));
        return choices.map(choice -> Transport.require(choice.path("adapter").asText(),
                choice.path("codec").asText(), choice.path("profile").asText())).distinct()
                .allMatch(adapter -> available(adapter, false) && (!nodes || available(adapter, true)));
    }

    @Override public boolean available() {
        return enabled && Files.isExecutable(build.resolve("benchmark_agent"))
                && Files.isRegularFile(root.resolve("web/server/build/libs/benchmark-agent.jar"))
                && Files.isRegularFile(root.resolve("tools/interaction_job.py"))
                && Files.isRegularFile(root.resolve("contracts/benchmark/v1/schema.json"));
    }

    @Override public void execute(Work work, Path directory, BooleanSupplier cancel, Consumer<Phase> progress,
                                  BiConsumer<Long, Long> counts)
            throws IOException, InterruptedException {
        if (!available() || cancel.getAsBoolean()) return;
        var manifest = new ObjectMapper().readTree(work.manifest());
        var request = manifest.path("request");
        boolean extended = longDuration(request);
        if (extended && !endurance) return;
        var quotas = manifest.path("plan").path("settings").path("quotas");
        int seconds = extended ? quotas.path("deadline_s").asInt() : 120;
        long startup = TimeUnit.SECONDS.toNanos(quotas.path("startup_s").asInt() + 30L);
        var builder = coordinator(directory, false);
        if (network(request)) isolateNetwork(builder);
        var process = builder.start();
        try (var input = process.getOutputStream(); var output = process.inputReader()) {
            input.write(job(work));
            input.flush();
            long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(seconds);
            long idleUntil = System.nanoTime() + startup;
            while (true) {
                boolean exited = process.waitFor(200, TimeUnit.MILLISECONDS);
                while (output.ready()) {
                    String line = output.readLine();
                    if (line == null) break;
                    if (extended) idleUntil = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
                    if (extended && line.equals("heartbeat")) continue;
                    if (line.matches("counts [0-9]{1,7} [0-9]{1,7}")) {
                        var values = line.split(" ");
                        counts.accept(Long.valueOf(values[1]), Long.valueOf(values[2]));
                    } else {
                        var phase = ValuedEnum.fromValue(Phase.class, line).orElseThrow(IOException::new);
                        if (extended && phase == Phase.WARMING) idleUntil = System.nanoTime() + startup;
                        if (extended && phase == Phase.VALIDATING)
                            idleUntil = System.nanoTime() + TimeUnit.SECONDS.toNanos(570);
                        progress.accept(phase);
                    }
                }
                long now = System.nanoTime();
                if (exited || cancel.getAsBoolean() || now >= until || (extended && now >= idleUntil)) break;
            }
        } finally {
            // Closing stdin first lets the coordinator stop and reap both process groups.
            if (process.isAlive() && !process.waitFor(35, TimeUnit.SECONDS)) {
                process.descendants().forEach(ProcessHandle::destroyForcibly);
                process.destroyForcibly().waitFor();
            }
        }
    }

    @Override public void recover(Work work, Path directory) throws IOException {
        var request = new ObjectMapper().readTree(work.manifest()).path("request");
        if (request.path("placement").asText().equals("two_hosts") || network(request)) return;
        var process = coordinator(directory, true).redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
        try {
            try (var input = process.getOutputStream()) {
                input.write(job(work));
            }
            process.waitFor(12, TimeUnit.SECONDS);
        } catch (InterruptedException stopped) {
            Thread.currentThread().interrupt();
        } finally {
            if (process.isAlive()) process.destroyForcibly();
        }
    }

    private ProcessBuilder coordinator(Path directory, boolean recover) {
        var builder = new ProcessBuilder("python3", "-B", "tools/interaction_job.py", build.toString(), directory.toString())
                .directory(root.toFile()).redirectError(ProcessBuilder.Redirect.DISCARD);
        if (recover) builder.command().add("recover");
        String path = builder.environment().getOrDefault("PATH", "/usr/bin:/bin");
        builder.environment().clear();
        builder.environment().put("PATH", path);
        builder.environment().put("LANG", "C.UTF-8");
        return builder;
    }

    private static boolean network(tools.jackson.databind.JsonNode request) {
        return request.path("scenario").path("id").asText().equals("S08");
    }

    private void isolateNetwork(ProcessBuilder builder) throws IOException {
        builder.command().addAll(0, List.of("unshare", "--user", "--map-current-user", "--net", "--keep-caps", "--"));
        builder.environment().put("KOHMAR_PARENT_NETNS", Files.readSymbolicLink(Path.of("/proc/self/ns/net")).toString());
    }

    private boolean networkAvailable() {
        try {
            var builder = coordinator(Path.of("probe-network"), false).redirectOutput(ProcessBuilder.Redirect.DISCARD);
            isolateNetwork(builder);
            var process = builder.start();
            try {
                return process.waitFor(5, TimeUnit.SECONDS) && process.exitValue() == 0;
            } finally {
                if (process.isAlive()) process.destroyForcibly();
            }
        } catch (IOException unavailable) {
            return false;
        } catch (InterruptedException stopped) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    private byte[] job(Work work) {
        String job = "{\"attempt\":\"" + work.attempt().value() + "\",\"ordinal\":" + work.repeat()
                + ",\"generation\":" + work.generation() + ",\"attempt_number\":" + work.number()
                + ",\"manifest\":" + work.manifest() + ",\"proof\":" + work.proof() + "}\n";
        return job.getBytes(StandardCharsets.UTF_8);
    }
}
