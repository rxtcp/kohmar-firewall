package org.kohmar.web.experiment.infrastructure.filesystem;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import org.jspecify.annotations.Nullable;
import org.kohmar.web.experiment.application.StudyArchives;
import org.kohmar.web.experiment.application.StudyFiles;
import org.kohmar.web.experiment.application.StudyReportExports;
import org.kohmar.web.experiment.application.StudyViews;
import org.kohmar.web.experiment.domain.ExperimentId;
import org.kohmar.web.experiment.domain.JobKey;
import org.kohmar.web.experiment.domain.Study.ArchiveId;
import org.kohmar.web.experiment.domain.Study.Artifact;
import org.kohmar.web.experiment.domain.Study.Rejected;
import org.kohmar.web.experiment.infrastructure.benchmark.Contract;
import org.kohmar.web.experiment.infrastructure.benchmark.PublishedStudyEvidence;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

@Component
class PortableStudyArchives implements StudyArchives {
    private static final String GUIDE = """
            # Архив исследования Kohmar

            `checksums.sha256` содержит SHA-256 всех файлов архива. Проверьте перечень
            командой `sha256sum -c checksums.sha256` после безопасной распаковки.

            `manifest.json` хранит происхождение, `plan/request.json` — параметры запуска,
            `plan/schedule.jsonl` — порядок, `inputs/index.json` — хеши входов.
            Первичные записи расположены в `runs/*/*/observations/`, схемы сохранены вместе
            с попыткой. Режимы анализа и группировки описаны в `analysis/method.json`.

            Для пересчёта используйте `python3 tools/check_study_archive.py <архив.zip>`
            из соответствующей ревизии репозитория. Для повторного запуска импортируйте
            архив, откройте параметры и проверьте доступность локальных агентов.
            """;
    private final Path data;
    private final StudyViews views;
    private final StudyFiles files;
    private final PublishedStudyEvidence evidence;
    private final StudyReportExports exports;
    private final ObjectMapper json;

    PortableStudyArchives(@Value("${kohmar.data}") Path data, StudyViews views, StudyFiles files,
                          PublishedStudyEvidence evidence, StudyReportExports exports, ObjectMapper json) {
        this.data = data.toAbsolutePath().normalize();
        this.views = views;
        this.files = files;
        this.evidence = evidence;
        this.exports = exports;
        this.json = json;
    }

    @Override
    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public Download export(JobKey study) {
        var card = json.readTree(views.card(study));
        Path temporary = null;
        try {
            temporary = Files.createTempFile(directory("staging"), "export-", ".zip");
            try (var zip = new ArchiveZip.Writer(temporary)) {
                export(study, card, zip);
                zip.finish();
            }
            long size = Files.size(temporary);
            if (size > ArchiveZip.MAX_ARCHIVE) throw new Rejected("quota", "archive");
            return new Download(temporary, size, ArchiveZip.checksum(temporary));
        } catch (IOException | RuntimeException failure) {
            remove(temporary);
            if (failure instanceof Rejected rejected) throw rejected;
            throw new Rejected("integrity", "archive");
        }
    }

    private void export(JobKey study, JsonNode card, ArchiveZip.Writer zip) throws IOException {
        var manifest = json.createObjectNode().put("archive_version", 1).put("metrics_version", 1).put("owner", "anonymous");
        var provenance = manifest.putObject("provenance").put("study_id", study.id().value().toString());
        for (String field : List.of("plan_sha256", "status", "created_at", "relation", "parent_id")) provenance.set(field, card.path(field));
        var structure = manifest.putArray("runs");
        var ledger = json.createArrayNode();
        var inputs = json.createObjectNode().put("schema_version", 1).put("method", "regenerate-contract-v1");
        var inputRows = inputs.putArray("runs");
        var analysis = json.createObjectNode().put("schema_version", 1).put("study_id", study.id().value().toString());
        var selected = analysis.putArray("selected");
        var environments = json.createArrayNode();
        int attempts = 0;
        for (int offset = 0, total = card.path("total").asInt(); offset < total; offset += 50) {
            for (String runDocument : views.runs(study, null, offset, 50)) {
                var run = json.readTree(runDocument);
                String runId = run.path("id").asText();
                var archivedRun = structure.addObject().put("id", runId);
                for (String key : List.of("variant_id", "ordinal", "repeat_index", "parameters")) archivedRun.set(key, run.path(key));
                var schedule = ledger.addObject().put("run_id", runId).put("ordinal", run.path("ordinal").asInt())
                        .put("repeat_index", run.path("repeat_index").asInt());
                schedule.set("parameters", run.path("parameters"));
                var archivedAttempts = archivedRun.putArray("attempts");
                for (var attempt : run.path("attempts")) {
                    attempts++;
                    var state = writeAttempt(zip, runId, attempt, environments);
                    archivedAttempts.add(state);
                    if (state.path("scheduled_input").isObject()) {
                        inputRows.add(state.path("scheduled_input"));
                        schedule.set("input", state.path("scheduled_input"));
                    }
                    if (state.path("selected").asBoolean()) {
                        var report = evidence.document(attempt, "report.json", 2L << 20);
                        StudyArchiveLayout.require(report.path("valid").asBoolean() && report.equals(attempt.path("metrics").path("report")),
                                "archive_report");
                        selected.addObject().put("run_id", runId).put("attempt_id", attempt.path("id").asText()).set("report", report);
                    }
                }
            }
        }
        analysis.put("accepted_runs", selected.size()).put("runs", structure.size()).put("attempts", attempts);
        manifest.put("input_mode", inputRows.isEmpty() ? "analysis_only" : "regenerate");
        var resolved = json.createObjectNode().put("plan_sha256", card.path("plan_sha256").asText());
        resolved.set("request", card.path("request"));
        resolved.set("proof", card.path("proof"));
        zip.entry("manifest.json", Contract.canonical(manifest));
        zip.entry("plan/request.json", Contract.canonical(card.path("request")));
        zip.entry("plan/resolved.json", Contract.canonical(resolved));
        zip.entry("plan/schedule.jsonl", lines(ledger));
        zip.entry("inputs/index.json", Contract.canonical(inputs));
        for (String role : List.of("cpp", "java")) {
            var environment = json.createObjectNode().put("node", role);
            environment.set("snapshots", environments);
            zip.entry("environment/" + role + ".json", Contract.canonical(environment));
        }
        zip.entry("analysis/method.json", Contract.canonical(json.createObjectNode().put("schema_version", 1)
                .put("metrics", "benchmark/v1").put("selection", "one complete valid attempt per run")));
        zip.entry("analysis/summary.json", Contract.canonical(analysis));
        zip.entry("analysis/summary.csv", exports.render(analysis.toString(), StudyReportExports.Format.CSV));
        zip.entry("report.pdf", exports.render(analysis.toString(), StudyReportExports.Format.PDF));
        zip.entry("README.md", GUIDE.getBytes(StandardCharsets.UTF_8));
    }

    private ObjectNode writeAttempt(ArchiveZip.Writer zip, String run, JsonNode attempt, JsonNode environments) throws IOException {
        String id = attempt.path("id").asText();
        String base = StudyArchiveLayout.base(run, id);
        var state = json.createObjectNode().put("id", id).put("run_id", run);
        for (String field : List.of("number", "phase", "last_phase", "selected", "validity", "reason", "started_at", "finished_at"))
            state.set(field, attempt.path(field));
        var index = state.putObject("files");
        var resources = new ArrayList<Artifact>();
        for (var file : attempt.path("files")) {
            if (!file.path("state").asText().equals("published")) continue;
            String name = file.path("name").asText();
            String location = StudyArchiveLayout.artifact(base, name);
            var artifact = evidence.artifact(attempt, name);
            zip.entry(location, artifact.size(), target -> files.transfer(artifact, target));
            index.put(name, location);
            if (name.matches("resource-[0-9]+\\.jsonl")) resources.add(artifact);
        }
        if (index.has("plan.json")) {
            var plan = evidence.document(attempt, "plan.json", 8L << 20);
            var entry = plan.path("manifest").path("runs").path(plan.path("repeat").asInt(-1));
            var input = state.putObject("scheduled_input").put("attempt_id", id).put("run_id", run);
            input.set("inputs_sha256", entry.path("inputs_sha256"));
            input.set("schedule_sha256", entry.path("schedule_sha256"));
        }
        if (index.has("before.json") && environments.isArray()) environments.asArray().addObject()
                .put("attempt_id", id).put("before", index.path("before.json").asText()).put("after", index.path("after.json").asText());
        if (index.has("events.json")) {
            var eventFile = evidence.artifact(attempt, "events.json");
            if (eventFile.size() > 4L << 20) throw new Rejected("size", "events");
            zip.entry(base + "events.jsonl", lines(json.readTree(files.read(eventFile))));
        } else zip.entry(base + "events.jsonl", new byte[0]);
        resources.sort(Comparator.comparingInt(file -> Integer.parseInt(file.name().substring(9, file.name().length() - 6))));
        long resourceBytes = resources.stream().mapToLong(Artifact::size).sum();
        if (resourceBytes <= ArchiveZip.MAX_ENTRY) {
            zip.entry(base + "resources.jsonl", resourceBytes, output -> {
                for (var block : resources) files.transfer(block, output);
            });
        } else {
            var reference = json.createObjectNode().put("block_index", index.path("resource-index.json").asText());
            zip.entry(base + "resources.jsonl", (reference + "\n").getBytes(StandardCharsets.UTF_8));
        }
        zip.entry(base + "status.json", Contract.canonical(state));
        return state;
    }

    @Override public String importArchive(String owner, InputStream input) {
        Path work = null;
        try {
            work = Files.createTempDirectory(directory("staging"), "import-");
            var upload = work.resolve("uploaded.zip");
            var content = Files.createDirectory(work.resolve("content"));
            ArchiveZip.upload(input, upload);
            var checksums = ArchiveZip.unpack(upload, content);
            StudyArchiveLayout.validate(json, content, checksums);
            var id = new ArchiveId(ExperimentId.generate(Instant.now()).value());
            publish(owner, id, content);
            return summary(owner, id);
        } catch (IOException | JacksonException invalid) {
            throw new Rejected("integrity", "archive");
        } finally { remove(work); }
    }

    private synchronized void publish(String owner, ArchiveId id, Path content) throws IOException {
        Path root = directory("imported/" + ownerKey(owner));
        try (var entries = Files.list(root)) {
            if (entries.limit(32).count() >= 32) throw new Rejected("quota", "archives");
        }
        Files.move(content, ExperimentPaths.within(root, id.value().toString()), StandardCopyOption.ATOMIC_MOVE);
    }

    @Override public String summary(String owner, ArchiveId archive) {
        return read(owner, archive, (folder, sums) -> {
            var manifest = verified(folder, sums, "manifest.json");
            var value = json.createObjectNode().put("id", archive.value().toString());
            value.set("archive_version", manifest.path("archive_version"));
            value.set("provenance", manifest.path("provenance"));
            value.set("input_mode", manifest.path("input_mode"));
            value.set("analysis", verified(folder, sums, "analysis/summary.json"));
            return value.toString();
        });
    }

    @Override public String request(String owner, ArchiveId archive) {
        return read(owner, archive, (folder, sums) -> verified(folder, sums, "plan/request.json").toString());
    }

    @Override public Download file(String owner, ArchiveId archive, String name) {
        ArchiveZip.name(name);
        var root = imported(owner, archive);
        try {
            var sums = ArchiveZip.checksums(root.resolve("checksums.sha256"));
            if (!sums.containsKey(name)) throw Rejected.missing();
            var file = ExperimentPaths.within(root, name);
            var sha = ArchiveZip.checksum(file);
            StudyArchiveLayout.require(sha.equals(sums.get(name)), "checksums");
            return new Download(file, Files.size(file), sha);
        } catch (IOException damaged) { throw new Rejected("integrity", "archive"); }
    }

    @FunctionalInterface private interface Read { String data(Path root, Map<String, String> sums) throws IOException; }

    private String read(String owner, ArchiveId archive, Read read) {
        var root = imported(owner, archive);
        try { return read.data(root, ArchiveZip.checksums(root.resolve("checksums.sha256"))); }
        catch (IOException | JacksonException damaged) { throw new Rejected("integrity", "archive"); }
    }

    private Path imported(String owner, ArchiveId archive) {
        var root = ExperimentPaths.within(data, "interaction/archives/imported/" + ownerKey(owner) + "/" + archive.value());
        if (!Files.isDirectory(root)) throw Rejected.missing();
        return root;
    }

    private JsonNode verified(Path folder, Map<String, String> sums, String name) throws IOException {
        var path = ExperimentPaths.within(folder, name);
        StudyArchiveLayout.require(ArchiveZip.checksum(path).equals(sums.get(name)), "checksums");
        return StudyArchiveLayout.document(json, folder, name);
    }

    private Path directory(String name) throws IOException {
        return Files.createDirectories(ExperimentPaths.within(data, "interaction/archives/" + name));
    }

    private static String ownerKey(String owner) {
        return java.util.HexFormat.of().formatHex(ArchiveZip.digest().digest(owner.getBytes(StandardCharsets.UTF_8)));
    }

    private static byte[] lines(JsonNode items) {
        StudyArchiveLayout.require(items.isArray(), "archive_events");
        var result = new StringBuilder();
        for (var item : items) result.append(item).append('\n');
        return result.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static void remove(@Nullable Path path) {
        if (path == null) return;
        try (var tree = Files.walk(path)) {
            for (var entry : tree.sorted(Comparator.reverseOrder()).toList()) Files.deleteIfExists(entry);
        } catch (IOException failure) {
            throw new Rejected("integrity", "archive_cleanup");
        }
    }
}
