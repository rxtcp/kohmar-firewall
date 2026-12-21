package org.kohmar.web.experiment.infrastructure.process;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;
import java.util.jar.JarFile;
import org.kohmar.web.experiment.domain.CodecFormat;

final class InstalledCodecs {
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
            for (String item : classpath.split(" ")) {
                if (format != CodecFormat.PROTOBUF && item.equals("agent-libs/protobuf-java.jar")) continue;
                if (format != CodecFormat.MESSAGEPACK && item.startsWith("agent-libs/msgpack-core-")) continue;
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
