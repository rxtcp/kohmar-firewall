package org.kohmar.web.experiment.infrastructure.process;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.jar.JarFile;
import org.kohmar.web.experiment.domain.CodecFormat;

final class InstalledCodecs {
    private static final Set<String> CBOR_RUNTIME = Set.of("agent-libs/cbor-4.5.5.jar",
            "agent-libs/numbers-1.8.2.jar", "agent-libs/datautilities-1.1.0.jar");
    private static final String FLATBUFFERS_RUNTIME = "agent-libs/flatbuffers-java-25.2.10.jar";
    private static final String CAPNP_RUNTIME = "agent-libs/runtime-0.1.16.jar";
    private final Path build;
    private final Path root;

    InstalledCodecs(Path build, Path root) {
        this.build = build;
        this.root = root;
    }

    private boolean agent(CodecFormat format) throws IOException {
        var libs = root.resolve("web/server/build/libs");
        try (var jar = new JarFile(libs.resolve("benchmark-agent.jar").toFile())) {
            var manifest = jar.getManifest();
            if (manifest == null) return false;
            var classpath = manifest.getMainAttributes().getValue("Class-Path");
            if (classpath == null) return false;
            var entries = List.of(classpath.split(" "));
            for (String item : entries) {
                if (format != CodecFormat.PROTOBUF && item.equals("agent-libs/protobuf-java.jar")) continue;
                if (format != CodecFormat.MESSAGEPACK && item.startsWith("agent-libs/msgpack-core-")) continue;
                if (format != CodecFormat.CBOR && CBOR_RUNTIME.contains(item)) continue;
                if (format != CodecFormat.FLATBUFFERS && item.equals(FLATBUFFERS_RUNTIME)) continue;
                if (format != CodecFormat.CAPNP && item.equals(CAPNP_RUNTIME)) continue;
                if (!Files.isRegularFile(libs.resolve(item)) || !Files.isReadable(libs.resolve(item))) return false;
            }
            String prefix = "org/kohmar/web/experiment/infrastructure/benchmark/";
            return switch (format) {
                case JSON -> jar.getEntry(prefix + "JsonCodec.class") != null;
                case PROTOBUF -> jar.getEntry(prefix + "ProtoCodec.class") != null
                        && jar.getEntry("org/kohmar/agent/proto/Messages.class") != null
                        && jar.getEntry("META-INF/services/org.kohmar.web.experiment.infrastructure.benchmark.Codec") != null
                        && classpath.contains("agent-libs/protobuf-java.jar")
                        && Files.isRegularFile(root.resolve("contracts/benchmark/v1/codec/messages.proto"));
                case MESSAGEPACK -> jar.getEntry(prefix + "MessagePackCodec.class") != null
                        && classpath.contains("agent-libs/msgpack-core-0.9.12.jar");
                case CBOR -> jar.getEntry(prefix + "CborCodec.class") != null && entries.containsAll(CBOR_RUNTIME);
                case FLATBUFFERS -> jar.getEntry(prefix + "FlatBuffersCodec.class") != null
                        && jar.getEntry("org/kohmar/agent/flat/Envelope.class") != null && entries.contains(FLATBUFFERS_RUNTIME)
                        && Files.isRegularFile(root.resolve("contracts/benchmark/v1/codec/messages.fbs"));
                case CAPNP -> jar.getEntry(prefix + "CapnpCodec.class") != null
                        && jar.getEntry("org/kohmar/agent/capwire/Messages.class") != null && entries.contains(CAPNP_RUNTIME)
                        && Files.isRegularFile(root.resolve("contracts/benchmark/v1/codec/messages.capnp"));
                case BINARY -> jar.getEntry(prefix + "BinaryCodec.class") != null
                        && Files.isRegularFile(root.resolve("contracts/benchmark/v1/codec/binary-v1.json"));
            };
        }
    }

    static boolean probe(String... command) throws IOException, InterruptedException {
        var builder = new ProcessBuilder(command)
                .redirectError(ProcessBuilder.Redirect.DISCARD).redirectOutput(ProcessBuilder.Redirect.DISCARD);
        builder.environment().clear();
        var process = builder.start();
        try {
            return process.waitFor(6, TimeUnit.SECONDS) && process.exitValue() == 0;
        } finally {
            if (process.isAlive()) process.destroyForcibly();
        }
    }

    boolean available(CodecFormat format) {
        Path executable = build.resolve(format.executable());
        if (!Files.isExecutable(executable) || !Files.isRegularFile(root.resolve("tools/interaction/codecs.py")))
            return false;
        try {
            if (!agent(format)) return false;
            // The class path alone cannot show whether the installed runtime can load the generated types.
            return probe(executable.toString(), format.value(), "probe")
                    && probe("java", "-Xmx40m", "-XX:ActiveProcessorCount=2", "-XX:-UsePerfData", "-jar",
                            root.resolve("web/server/build/libs/benchmark-agent.jar").toString(),
                            "codec", format.value(), "probe");
        } catch (IOException failure) {
            return false;
        } catch (InterruptedException stopped) {
            Thread.currentThread().interrupt();
            return false;
        }
    }
}
