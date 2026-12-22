package org.kohmar.web.experiment.infrastructure.filesystem;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.DigestOutputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import org.kohmar.web.experiment.domain.CodecFormat;
import org.kohmar.web.experiment.infrastructure.benchmark.NativeProfiles;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
public class StudyEnvironment {
    private final Path root;
    private final Path data;
    private final String build;
    private final String cpu;
    private final String image;

    StudyEnvironment(@Value("${kohmar.data}") Path data,
                     @Value("${kohmar.interaction.root:../..}") String root,
                     @Value("${kohmar.interaction.build:}") String build,
                     @Value("${kohmar.interaction.cpu-profile:local}") String cpu,
                     @Value("${kohmar.interaction.image:host}") String image) {
        this.root = Path.of(root);
        this.data = data.toAbsolutePath().normalize();
        this.build = build;
        this.cpu = cpu;
        this.image = image;
    }

    private static String hash(Path path) {
        try {
            var hash = MessageDigest.getInstance("SHA-256");
            try (var source = Files.newInputStream(path);
                 var sink = new DigestOutputStream(OutputStream.nullOutputStream(), hash)) {
                source.transferTo(sink);
            }
            return HexFormat.of().formatHex(hash.digest());
        } catch (IOException unavailable) {
            return "unavailable";
        } catch (NoSuchAlgorithmException failure) {
            throw new IllegalStateException(failure);
        }
    }

    private static String field(String file, String name) {
        try (var lines = Files.lines(Path.of(file))) {
            return lines.filter(line -> line.startsWith(name)).map(line -> line.substring(line.indexOf(':') + 1).strip())
                    .findFirst().orElse("unavailable");
        } catch (IOException failure) {
            return "unavailable";
        }
    }

    public long space() {
        var path = data;
        while (!Files.exists(path) && path.getParent() != null) path = path.getParent();
        try {
            return Files.getFileStore(path).getUsableSpace();
        } catch (IOException unavailable) {
            return 0;
        }
    }

    public Map<String, String> codec(List<String> codecs) {
        var proof = describe();
        proof.remove("cpp_sha256");
        for (String id : codecs) {
            String executable = CodecFormat.require(id).executable();
            proof.put(id + "_sha256", build.isBlank() ? "unavailable" : hash(Path.of(build, executable)));
        }
        if (codecs.contains("K02"))
            proof.put("proto_sha256", hash(root.resolve("contracts/benchmark/v1/codec/messages.proto")));
        if (codecs.contains("K05"))
            proof.put("flatbuffers_sha256", hash(root.resolve("contracts/benchmark/v1/codec/messages.fbs")));
        if (codecs.contains("K06"))
            proof.put("capnp_sha256", hash(root.resolve("contracts/benchmark/v1/codec/messages.capnp")));
        if (codecs.contains("K07"))
            proof.put("binary_schema_sha256", hash(root.resolve("contracts/benchmark/v1/codec/binary-v1.json")));
        proof.put("codec_runner_sha256", hash(root.resolve("tools/interaction/codecs.py")));
        proof.put("codec_schema_sha256", hash(root.resolve("contracts/benchmark/v1/codec/schema.json")));
        proof.remove("t01_sha256");
        return proof;
    }

    public Map<String, String> transport(List<String> variants) {
        var proof = describe();
        if (variants.contains("T12")) proof.put("T12_sha256", proof.getOrDefault("cpp_sha256", "unavailable"));
        for (var transport : java.util.List.of("T14", "T15"))
            if (variants.contains(transport)) proof.put(transport + "_sha256", proof.getOrDefault("cpp_sha256", "unavailable"));
        if (variants.contains("T05") || variants.contains("T13")) {
            var binary = build.isBlank() ? "unavailable" : hash(Path.of(build, "benchmark_agent_grpc"));
            if (variants.contains("T05")) proof.put("T05_sha256", binary);
            if (variants.contains("T13")) proof.put("T13_sha256", binary);
            proof.put("service_sha256", hash(root.resolve("contracts/benchmark/v1/codec/service.proto")));
        }
        if (variants.contains("T20")) {
            proof.put("T20_sha256", build.isBlank() ? "unavailable" : hash(Path.of(build, "benchmark_agent_rabbit")));
            proof.put("rabbit_sha256", build.isBlank() ? "unavailable" : hash(Path.of(build, "rabbit-runtime/rabbitmq/sbin/rabbitmq-server")));
            proof.put("rabbit_beam_sha256", build.isBlank() ? "unavailable" : hash(Path.of(build, "rabbit-runtime/erlang/erts-15.2.7/bin/beam.smp")));
        }
        if (variants.contains("T22")) {
            proof.put("T22_sha256", build.isBlank() ? "unavailable" : hash(Path.of(build, "benchmark_agent_nats")));
            proof.put("nats_sha256", build.isBlank() ? "unavailable" : hash(Path.of(build, "nats-runtime/bin/nats-server")));
        }
        if (variants.contains("T21")) {
            proof.put("T21_sha256", build.isBlank() ? "unavailable" : hash(Path.of(build, "benchmark_agent_kafka")));
            proof.put("kafka_sha256", hash(root.resolve("tools/interaction/kafka.py")));
            var kafkaAgent = root.resolve("web/server/build/libs/benchmark-agent-kafka.jar");
            if (Files.isRegularFile(kafkaAgent)) proof.put("kafka_agent_sha256", hash(kafkaAgent));
            if (!build.isBlank()) {
                Path runtime = Path.of(build, "kafka-runtime");
                for (String config : List.of("log4j2.yaml", "tools-log4j2.yaml")) {
                    proof.put("kafka_runtime/" + config, hash(runtime.resolve("config").resolve(config)));
                }
                try (var libraries = Files.list(runtime.resolve("libs"))) {
                    libraries.filter(path -> path.getFileName().toString().endsWith(".jar"))
                            .forEach(path -> proof.put("kafka_runtime/" + path.getFileName(), hash(path)));
                } catch (IOException missing) {
                    proof.put("kafka_runtime/unavailable", "unavailable");
                }
            }
        }
        if (variants.contains("T19")) {
            proof.put("T19_sha256", build.isBlank() ? "unavailable" : hash(Path.of(build, "benchmark_agent_quic")));
            proof.put("quic_sha256", build.isBlank() ? "unavailable" : hash(Path.of(build, "libkohmar_quic.so")));
        }
        if (variants.contains("T18"))
            proof.put("T18_sha256", build.isBlank() ? "unavailable" : hash(Path.of(build, "benchmark_agent_zmq")));
        if (variants.contains("T17")) {
            proof.put("T17_sha256", build.isBlank() ? "unavailable" : hash(Path.of(build, "benchmark_agent_grpc")));
            proof.put("service_unary_sha256", hash(root.resolve("contracts/benchmark/v1/codec/service_unary.proto")));
        }
        if (variants.contains("T10")) {
            proof.put("T10_sha256", build.isBlank() ? "unavailable" : hash(Path.of(build, "benchmark_agent_mqtt")));
            proof.put("broker_sha256", build.isBlank() ? "unavailable" : hash(Path.of(build, "mqtt-broker")));
            proof.put("broker_runner_sha256", hash(root.resolve("tools/interaction/broker.py")));
        }
        if (variants.stream().anyMatch(NativeProfiles::supports)) {
            proof.put("native_sha256", build.isBlank() ? "unavailable" : hash(Path.of(build, "libbenchmark_native.so")));
            proof.put("native_runner_sha256", hash(root.resolve("tools/interaction/native.py")));
        }
        if (variants.contains("T11"))
            proof.put("jna_sha256", hash(root.resolve("web/server/build/libs/agent-libs/jna-5.19.1.jar")));
        boolean protobuf = variants.stream().anyMatch(id -> List.of("T02", "T04", "T05", "T06", "T07", "T10", "T13", "T16", "T17", "T18", "T19", "T20", "T21", "T22").contains(id));
        if (protobuf) {
            String binary = build.isBlank() ? "unavailable" : hash(Path.of(build, "benchmark_agent_pb"));
            if (variants.contains("T06")) proof.put("T06_sha256", binary);
            if (variants.contains("T16")) proof.put("T16_sha256", binary);
            if (variants.contains("T07")) {
                proof.put("T07_sha256", binary);
                proof.put("ring_sha256", build.isBlank() ? "unavailable" : hash(Path.of(build, "libbenchmark_ipc_ring.so")));
            }
            if (variants.stream().anyMatch(id -> List.of("T02", "T04", "T05").contains(id))) proof.put("T02_sha256", binary);
            for (var name : List.of("messages", "transport"))
                proof.put(name + "_sha256", hash(root.resolve("contracts/benchmark/v1/codec/" + name + ".proto")));
        }
        return proof;
    }

    public Map<String, String> describe() {
        var result = new TreeMap<String, String>();
        result.put("cpu_profile", cpu);
        result.put("cpu_model", field("/proc/cpuinfo", "model name"));
        result.put("cpu_allowed", field("/proc/self/status", "Cpus_allowed_list"));
        result.put("kernel", System.getProperty("os.version"));
        result.put("jdk", Runtime.version().toString());
        result.put("image", image);
        result.put("cpp_sha256", build.isBlank() ? "unavailable" : hash(Path.of(build, "benchmark_agent")));
        var libs = root.resolve("web/server/build/libs");
        result.put("java_sha256", hash(libs.resolve("benchmark-agent.jar")));
        result.put("runner_sha256", hash(root.resolve("tools/interaction_job.py")));
        for (String module : List.of("executor", "passport", "peer", "t01"))
            result.put(module + "_sha256", hash(root.resolve("tools/interaction/" + module + ".py")));
        result.put("contract_sha256", hash(root.resolve("contracts/benchmark/v1/schema.json")));
        try (var jars = Files.list(libs.resolve("agent-libs"))) {
            jars.filter(p -> p.toString().endsWith(".jar")).forEach(p -> result.put(p.getFileName().toString(), hash(p)));
        } catch (IOException missing) {
            result.put("libraries", "unavailable");
        }
        return result;
    }
}
