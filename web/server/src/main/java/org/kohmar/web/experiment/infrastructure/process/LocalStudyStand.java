package org.kohmar.web.experiment.infrastructure.process;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;
import java.util.function.BiConsumer;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import org.kohmar.web.experiment.application.StudyStand;
import org.kohmar.web.experiment.domain.CodecFormat;
import org.kohmar.web.experiment.domain.Study.Phase;
import org.kohmar.web.experiment.domain.Study.Work;
import org.kohmar.web.shared.domain.ValuedEnum;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
class LocalStudyStand implements StudyStand {
    private final Path root;
    private final Path build;
    private final boolean enabled;
    private final InstalledCodecs codecs;

    LocalStudyStand(@Value("${kohmar.interaction.root:../..}") String root,
                    @Value("${kohmar.interaction.build:}") String directory) {
        this.root = Path.of(root).toAbsolutePath().normalize();
        enabled = !directory.isBlank();
        build = Path.of(directory).toAbsolutePath().normalize();
        codecs = new InstalledCodecs(build, this.root);
    }

    @Override public boolean available(CodecFormat format) {
        return available() && codecs.available(format);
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
        var builder = new ProcessBuilder("python3", "-B", "tools/interaction_job.py", build.toString(), directory.toString())
                .directory(root.toFile()).redirectError(ProcessBuilder.Redirect.DISCARD);
        String path = builder.environment().getOrDefault("PATH", "/usr/bin:/bin");
        builder.environment().clear();
        builder.environment().put("PATH", path);
        builder.environment().put("LANG", "C.UTF-8");
        var process = builder.start();
        try (var input = process.getOutputStream(); var output = process.inputReader()) {
            String job = "{\"attempt\":\"" + work.attempt().value() + "\",\"ordinal\":" + work.repeat()
                    + ",\"generation\":" + work.generation() + ",\"manifest\":" + work.manifest() + "}\n";
            input.write(job.getBytes(StandardCharsets.UTF_8));
            input.flush();
            long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(120);
            while (true) {
                boolean exited = process.waitFor(200, TimeUnit.MILLISECONDS);
                while (output.ready()) {
                    String line = output.readLine();
                    if (line == null) break;
                    if (line.matches("counts [0-9]{1,7} [0-9]{1,7}")) {
                        var values = line.split(" ");
                        counts.accept(Long.valueOf(values[1]), Long.valueOf(values[2]));
                    } else {
                        progress.accept(ValuedEnum.fromValue(Phase.class, line).orElseThrow(IOException::new));
                    }
                }
                if (exited || cancel.getAsBoolean() || System.nanoTime() >= until) break;
            }
        } finally {
            // Closing stdin first lets the coordinator stop and reap both process groups.
            if (process.isAlive() && !process.waitFor(35, TimeUnit.SECONDS)) {
                process.descendants().forEach(ProcessHandle::destroyForcibly);
                process.destroyForcibly().waitFor();
            }
        }
    }
}
