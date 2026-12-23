package org.kohmar.web.experiment.infrastructure.filesystem;

import java.io.IOException;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.kohmar.web.experiment.application.ExperimentFiles;
import org.kohmar.web.experiment.application.ExperimentOperations;
import org.kohmar.web.experiment.domain.Experiment;
import org.kohmar.web.experiment.domain.ExperimentId;
import org.kohmar.web.experiment.domain.ExperimentOptions;
import org.kohmar.web.experiment.domain.JobKey;
import org.kohmar.web.shared.domain.Rejection;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

@Component
class DiskExperimentFiles implements ExperimentFiles {
    private static final String CREATING = ".creating-";
    private static final String DELETING = ".deleting-";
    private static final String OUTCOME = ".outcome.json";
    private static final Set<String> RESERVED = Set.of("score", "series", "process.log", "metrics.json",
            "details.jsonl", "slices.json", "profile-snapshot");
    private final ObjectMapper mapper;
    private final Path directory;

    DiskExperimentFiles(ObjectMapper mapper, @Value("${kohmar.data}") Path data) throws IOException {
        this.mapper = mapper;
        directory = Files.createDirectories(data.resolve("experiments"));
    }

    @Override
    public Path directory(JobKey key) {
        return directory.resolve(key.owner()).resolve(key.id().toString());
    }

    private Path staged(Stage stage) {
        String prefix = stage.deleting() ? DELETING : CREATING;
        return directory(stage.key()).resolveSibling(prefix + stage.key().id());
    }

    @Override
    public List<Experiment.Input> upload(JobKey key, boolean importing, List<ExperimentOperations.Upload> uploads)
            throws IOException {
        var job = staged(new Stage(key, false));
        var uploaded = new ArrayList<Experiment.Input>();
        try {
            var inputs = Files.createDirectories(job.resolve("files"));
            for (var file : uploads) {
                Path path = ExperimentPaths.within(inputs, file.path());
                if (!importing && RESERVED.contains(inputs.relativize(path).getName(0).toString()))
                    throw new Rejection(Rejection.Reason.INVALID, "Upload conflicts with a report path");
                Files.createDirectories(path.getParent());
                try (var stream = file.source().open()) {
                    Files.copy(stream, path);
                }
                uploaded.add(new Experiment.Input(file.path(), Files.size(path), hash(path)));
            }
            return uploaded;
        } catch (IOException | RuntimeException error) {
            removeTree(job);
            throw error;
        }
    }

    @Override
    public ExperimentOptions resume(JobKey previous, JobKey next, Experiment source) throws IOException {
        var original = directory(previous).resolve("files");
        var job = staged(new Stage(next, false));
        var options = new LinkedHashMap<>(source.options().values());
        try {
            var inputs = Files.createDirectories(job.resolve("files"));
            for (var artifact : source.inputs()) {
                link(ExperimentPaths.within(original, artifact.path()), ExperimentPaths.within(inputs, artifact.path()));
            }
            if ("dataset".equals(options.get("mode"))) {
                var oldManifest = ExperimentPaths.within(original, String.valueOf(options.get("input")))
                        .resolveSibling("kohmar-manifest.json");
                if (Files.isRegularFile(oldManifest))
                    associateCompletedRuns(mapper.readTree(oldManifest.toFile()), original, inputs, oldManifest, options);
            }
            return new ExperimentOptions(options);
        } catch (IOException | RuntimeException error) {
            removeTree(job);
            throw error;
        }
    }

    private void associateCompletedRuns(JsonNode manifest, Path original, Path inputs, Path oldManifest,
                                        Map<String, Object> options) throws IOException {
        Path manifestDirectory = Objects.requireNonNull(oldManifest.getParent());
        for (JsonNode capture : manifest.path("captures")) {
            Path run = ExperimentPaths.within(manifestDirectory, capture.path("run").asText());
            if (!Files.isRegularFile(run.resolve("run.json"))) continue;
            try (var files = Files.list(run)) {
                for (Path file : files.filter(Files::isRegularFile).toList()) {
                    Path target = ExperimentPaths.within(inputs, original.relativize(file).toString());
                    if (!Files.exists(target)) link(file, target);
                }
            }
        }
        Path next = inputs.resolve(original.relativize(oldManifest)).resolveSibling("kohmar-resume.json");
        Storage.write(mapper, next, manifest);
        options.put("input", inputs.relativize(next).toString());
    }

    private static void link(Path source, Path target) throws IOException {
        Files.createDirectories(target.getParent());
        Files.createLink(target, source);
    }


    @Override
    public ExperimentOperations.Details details(JobKey key, Experiment job) throws IOException {
        Path inputs = directory(key).resolve("files");
        Path batch = inputs.resolve("batch-status.json");
        List<Map<String, Object>> progress = List.of();
        if (Files.isRegularFile(batch) && Files.size(batch) < 128 * 1024 && !job.options().importing())
            progress = mapper.readValue(batch.toFile(), new TypeReference<>() {});
        var paths = new ArrayList<ExperimentOperations.Artifact>();
        Files.walkFileTree(inputs, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attributes) {
                if (attributes.isRegularFile()) {
                    paths.add(new ExperimentOperations.Artifact(inputs.relativize(file).toString(), attributes.size()));
                }
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFileFailed(Path file, IOException error) throws IOException {
                // A running process can atomically replace a staging file during this listing.
                if (error instanceof NoSuchFileException && !file.equals(inputs)) return FileVisitResult.CONTINUE;
                throw error;
            }
        });
        paths.sort(Comparator.comparing(artifact -> Path.of(artifact.path())));
        return new ExperimentOperations.Details(job, paths, progress);
    }

    @Override
    public Path artifact(JobKey key, String path) {
        Path file = ExperimentPaths.within(directory(key).resolve("files"), path);
        if (!Files.isRegularFile(file)) throw new Rejection(Rejection.Reason.UNAVAILABLE, "Artifact unavailable");
        return file;
    }

    @Override
    public void stageDelete(JobKey key) throws IOException {
        Files.move(directory(key), staged(new Stage(key, true)), StandardCopyOption.ATOMIC_MOVE);
    }

    @Override
    public void resolve(Stage stage, boolean exists) throws IOException {
        if (exists) Files.move(staged(stage), directory(stage.key()), StandardCopyOption.ATOMIC_MOVE);
        else removeTree(staged(stage));
    }

    @Override
    public List<Stage> staged() throws IOException {
        var stages = new ArrayList<Stage>();
        try (var paths = Files.find(directory, 2, (path, attrs) -> attrs.isDirectory()
                && directory.relativize(path).getNameCount() == 2)) {
            for (Path path : paths.toList()) {
                String name = path.getFileName().toString();
                boolean deleting = name.startsWith(DELETING);
                String prefix = deleting ? DELETING : CREATING;
                if (name.startsWith(prefix))
                    key(path, name.substring(prefix.length())).ifPresent(key -> stages.add(new Stage(key, deleting)));
            }
        }
        return stages;
    }

    private Optional<JobKey> key(Path job, String name) {
        try {
            var id = new ExperimentId(UUID.fromString(name));
            if (id.toString().equals(name))
                return Optional.of(new JobKey(directory.relativize(job).getName(0).toString(), id));
        } catch (IllegalArgumentException invalid) {
            // Unknown directories do not belong to the recovery protocol.
        }
        return Optional.empty();
    }

    @Override
    public Map<JobKey, Outcome> outcomes() throws IOException {
        var pending = new HashMap<JobKey, Outcome>();
        try (var files = Files.find(directory, 3, (path, attrs) -> attrs.isRegularFile()
                && directory.relativize(path).getNameCount() == 3 && path.getFileName().toString().equals(OUTCOME))) {
            for (var file : files.toList()) {
                var job = Objects.requireNonNull(file.getParent());
                key(job, job.getFileName().toString()).ifPresent(key ->
                        pending.put(key, mapper.readValue(file.toFile(), Outcome.class)));
            }
        }
        return pending;
    }

    @Override
    public void journal(JobKey key, Outcome outcome) throws IOException {
        Storage.write(mapper, directory(key).resolve(OUTCOME), mapper.valueToTree(outcome));
    }

    @Override
    public void clearOutcome(JobKey key) throws IOException {
        Files.deleteIfExists(directory(key).resolve(OUTCOME));
    }

    private static String hash(Path path) throws IOException {
        try {
            var digest = MessageDigest.getInstance("SHA-256");
            try (var input = Files.newInputStream(path)) {
                byte[] buffer = new byte[65536];
                int size;
                while ((size = input.read(buffer)) != -1) digest.update(buffer, 0, size);
            }
            return HexFormat.of().formatHex(digest.digest());
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    private static void removeTree(Path path) throws IOException {
        if (!Files.exists(path)) return;
        try (var paths = Files.walk(path)) {
            for (var item : paths.sorted(Comparator.reverseOrder()).toList()) Files.delete(item);
        }
    }
}
