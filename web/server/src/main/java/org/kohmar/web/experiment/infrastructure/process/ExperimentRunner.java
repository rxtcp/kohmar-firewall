package org.kohmar.web.experiment.infrastructure.process;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import org.jspecify.annotations.Nullable;
import org.kohmar.web.experiment.application.Evaluator;
import org.kohmar.web.experiment.domain.ExperimentOptions;
import org.kohmar.web.experiment.infrastructure.filesystem.ExperimentPaths;
import org.kohmar.web.experiment.infrastructure.filesystem.Storage;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

@Component
class ExperimentRunner implements Evaluator {
    private static final long FILE_LIMIT = 256L * 1024 * 1024;
    private static final long DISK_LIMIT = 768L * 1024 * 1024;
    private static final Duration TIME_LIMIT = Duration.ofMinutes(10);
    private static final List<String> PROFILE_FILES = List.of("ads.settings", "flow.samples", "http.samples",
            "https.samples", "ftp.samples", "ssh.samples", "telnet.samples", "common.samples");
    private final ObjectMapper mapper;
    private final @Nullable Path evaluator;
    private final @Nullable Path profile;
    private final @Nullable Path tools;

    ExperimentRunner(ObjectMapper mapper, @Value("${kohmar.eval:}") String evaluator,
                     @Value("${kohmar.profile:}") String profile, @Value("${kohmar.tools:}") String tools) {
        this.mapper = mapper;
        this.evaluator = configured(evaluator).orElse(null);
        this.profile = configured(profile).orElse(null);
        this.tools = configured(tools).orElse(null);
    }

    private static Optional<Path> configured(String path) {
        return path.isBlank() ? Optional.empty() : Optional.of(Path.of(path).toAbsolutePath().normalize());
    }

    @Override
    public String run(Path root, ExperimentOptions options, AtomicBoolean cancelled)
            throws IOException, InterruptedException {
        var deadline = System.nanoTime() + TIME_LIMIT.toNanos();
        final Path directory = root.resolve("files");
        String mode = options.mode();
        if (mode.equals("import")) return "Imported reports";
        Path selectedProfile = options.profile().map(name -> ExperimentPaths.within(directory, name)).orElse(profile);
        if (selectedProfile == null || !Files.isDirectory(selectedProfile)) {
            throw new IOException("Evaluation profile is unavailable");
        }
        if (evaluator == null || !Files.isExecutable(evaluator)) {
            throw new IOException("ads_eval is unavailable");
        }
        selectedProfile = saveProfile(directory, selectedProfile);
        if (mode.equals("dataset")) {
            return dataset(root, directory, selectedProfile, options, cancelled, deadline);
        }
        Path capture = ExperimentPaths.within(directory, options.input());
        if (!Files.isRegularFile(capture)) throw new IOException("PCAP is unavailable");
        String id = options.capture();
        if (mode.equals("benchmark")) {
            int repeats = options.repeats();
            if (repeats < 2 || repeats > 15) throw new IOException("Choose between 2 and 15 repetitions");
            Path output = directory.resolve("series");
            process(root, cancelled, deadline, List.of("python3", tool("benchmark_pcap.py"),
                    "--ads-eval", evaluator.toString(), "--pcap", capture.toString(), "--profile",
                    selectedProfile.toString(), "--output", output.toString(), "--capture", id,
                    "--repeat", Integer.toString(repeats), "--conditions",
                    options.conditions()));
            if (!Files.isRegularFile(output.resolve("series.json"))) throw new IOException("Missing series.json");
        } else {
            score(root, cancelled, deadline, capture, id, selectedProfile, directory.resolve("score"));
        }
        return "Run completed";
    }

    private void score(Path root, AtomicBoolean cancelled, long deadline, Path capture, String id, Path selectedProfile,
                       Path output) throws IOException, InterruptedException {
        process(root, cancelled, deadline, List.of(Objects.requireNonNull(evaluator).toString(),
                "score", "--pcap", capture.toString(),
                "--capture", id, "--profile", selectedProfile.toString(), "--output", output.toString(), "--packets"));
        if (!Files.isRegularFile(output.resolve("run.json"))) throw new IOException("Missing run.json");
    }

    private String dataset(Path root, Path directory, Path profile, ExperimentOptions options, AtomicBoolean cancelled,
                           long deadline) throws IOException, InterruptedException {
        Path original = ExperimentPaths.within(directory, options.input());
        Path manifestDirectory = Objects.requireNonNull(original.getParent());
        if (Files.size(original) > 1024 * 1024) throw new IOException("Manifest exceeds 1 MiB");
        JsonNode manifest = mapper.readTree(original.toFile());
        if (!manifest.isObject() || !manifest.path("captures").isArray() || manifest.path("captures").size() > 64)
            throw new IOException("Expected a manifest with up to 64 captures");
        var captures = manifest.path("captures");
        for (var entry : captures) {
            for (String field : List.of("pcap", "run", "zeek")) {
                if (entry.hasNonNull(field)) ExperimentPaths.within(manifestDirectory, entry.path(field).asText());
            }
        }
        String script = tool("dataset_evaluation.py");
        process(root, cancelled, deadline, List.of("python3", script, original.toString(), "--validate-only"));
        Path completed = original.resolveSibling("kohmar-manifest.json");
        Path runs = Files.createDirectories(manifestDirectory.resolve("kohmar-runs"));
        String dataset = options.dataset();
        String split = options.split();
        List<String> included = new ArrayList<>();
        int failed = 0;
        var batch = mapper.createArrayNode();
        for (int position = 0; position < captures.size(); ++position) {
            var capture = (ObjectNode) captures.get(position);
            if (!capture.path("dataset").asText().equals(dataset) || !capture.path("split").asText().equals(split))
                continue;
            var id = capture.path("id").asText();
            var existing = ExperimentPaths.within(manifestDirectory, capture.path("run").asText());
            var progress = batch.addObject().put("capture", id).put("status", "running");
            Storage.write(mapper, directory.resolve("batch-status.json"), batch);
            if (!Files.isRegularFile(existing.resolve("run.json"))
                    || !mapper.readTree(existing.resolve("run.json").toFile()).path("status").asText().equals("complete")) {
                Path output = runs.resolve(Integer.toString(position));
                try {
                    score(root, cancelled, deadline,
                            ExperimentPaths.within(manifestDirectory, capture.path("pcap").asText()), id, profile, output);
                    capture.put("run", manifestDirectory.relativize(output).toString());
                } catch (IOException failure) {
                    if (cancelled.get() || System.nanoTime() > deadline) throw failure;
                    ++failed;
                    progress.put("status", "failed").put("detail", failure.getMessage());
                    Storage.write(mapper, directory.resolve("batch-status.json"), batch);
                    continue;
                }
            }
            included.add(id);
            progress.put("status", "complete").put("run", capture.path("run").asText());
            Storage.write(mapper, directory.resolve("batch-status.json"), batch);
            Storage.write(mapper, completed, manifest);
        }
        if (included.isEmpty()) throw new IOException("No complete score runs in the selected dataset and split");
        if (failed > 0 && !options.allowPartial()) {
            throw new IOException(failed + " captures failed; successful runs and the updated manifest were retained");
        }
        var arguments = new ArrayList<>(List.of("python3", script, completed.toString(), "--dataset", dataset,
                "--split", split, "--details", directory.resolve("details.jsonl").toString(),
                "--report", directory.resolve("metrics.json").toString(),
                "--slices", directory.resolve("slices.json").toString()));
        for (var id : included) {
            arguments.add("--capture");
            arguments.add(id);
        }
        process(root, cancelled, deadline, arguments);
        return "Metrics computed for " + included.size() + " captures; failed captures: " + failed;
    }

    private static Path saveProfile(Path directory, Path profile) throws IOException {
        Path snapshot = Files.createDirectory(directory.resolve("profile-snapshot"));
        for (String name : PROFILE_FILES) {
            Path input = profile.resolve(name);
            if (!Files.isRegularFile(input) || Files.size(input) > 64L * 1024 * 1024)
                throw new IOException("Missing or oversized profile file: " + name);
            Files.copy(input, snapshot.resolve(name));
        }
        return snapshot;
    }

    private String tool(String name) throws IOException {
        if (tools == null || !Files.isRegularFile(tools.resolve(name)))
            throw new IOException("Experiment tool is unavailable: " + name);
        return tools.resolve(name).toString();
    }

    private static void process(Path root, AtomicBoolean cancelled, long deadline, List<String> arguments)
            throws IOException, InterruptedException {
        if (cancelled.get()) throw new InterruptedException("Cancelled");
        if (System.nanoTime() >= deadline) throw new IOException("Job exceeded its time limit");
        if (diskBytes(root) >= DISK_LIMIT) throw new IOException("Job exceeded its disk limit");
        List<String> command = new ArrayList<>(List.of("/usr/bin/setsid", "/usr/bin/prlimit",
                "--as=2147483648", "--cpu=600", "--fsize=" + FILE_LIMIT, "--nofile=64", "--"));
        command.addAll(arguments);
        var builder = new ProcessBuilder(command).directory(root.toFile()).redirectErrorStream(true);
        builder.environment().clear();
        builder.environment().put("PATH", "/usr/bin:/bin");
        builder.environment().put("LC_ALL", "C.UTF-8");
        Path log = root.resolve("files/process.log");
        Files.writeString(log, String.join(" ", arguments) + "\n",
                java.nio.file.StandardOpenOption.CREATE, java.nio.file.StandardOpenOption.APPEND);
        var process = builder.redirectOutput(ProcessBuilder.Redirect.appendTo(log.toFile())).start();
        try {
            while (!process.waitFor(250, TimeUnit.MILLISECONDS)) {
                if (cancelled.get()) throw new InterruptedException("Cancelled");
                if (System.nanoTime() > deadline) throw new IOException("Job exceeded its time limit");
                if (diskBytes(root) > DISK_LIMIT) throw new IOException("Job exceeded its disk limit");
            }
            if (cancelled.get()) throw new InterruptedException("Cancelled");
            if (process.exitValue() != 0) throw new IOException("Tool exited with code " + process.exitValue()
                    + ". See process.log.");
        } catch (IOException | InterruptedException error) {
            terminate(process);
            throw error;
        }
    }

    private static long diskBytes(Path root) throws IOException {
        try (var files = Files.walk(root)) {
            long bytes = 0;
            for (var file : files.toList()) {
                if (Files.isRegularFile(file)) bytes += Files.size(file);
            }
            return bytes;
        }
    }

    private static void terminate(Process process) throws IOException, InterruptedException {
        groupSignal(process, "-TERM");
        // Give every process in the group a grace period before forcing termination.
        process.waitFor(2, TimeUnit.SECONDS);
        groupSignal(process, "-KILL");
        process.waitFor(2, TimeUnit.SECONDS);
    }

    private static void groupSignal(Process process, String signal) throws IOException, InterruptedException {
        new ProcessBuilder("/usr/bin/kill", signal, "--", "-" + process.pid())
                .redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.DISCARD)
                .start().waitFor(2, TimeUnit.SECONDS);
    }
}
