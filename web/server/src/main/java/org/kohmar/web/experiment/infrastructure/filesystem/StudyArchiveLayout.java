package org.kohmar.web.experiment.infrastructure.filesystem;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import org.kohmar.web.experiment.domain.Study.Rejected;
import org.kohmar.web.experiment.infrastructure.benchmark.Contract;
import org.kohmar.web.shared.domain.Identifiers;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

final class StudyArchiveLayout {
    static final Set<String> REQUIRED = Set.of("manifest.json", "plan/request.json", "plan/resolved.json", "plan/schedule.jsonl",
            "inputs/index.json", "environment/cpp.json", "environment/java.json", "analysis/method.json", "analysis/summary.json",
            "analysis/summary.csv", "report.pdf", "README.md");
    private static final Set<String> ARTIFACTS = Set.of("result.json", "events.json", "before.json", "after.json", "plan.json",
            "report.json", "summary.json", "schema.json", "sender.json", "source.json", "fault.json", "network.json", "broker.json",
            "handler.jsonl", "handler.jsonl.gz", "polls.jsonl.gz", "polls.jsonl", "messages.proto", "messages.fbs", "messages.capnp", "transport.proto", "service.proto", "unary.proto",
            "binary-v1.json", "cpp/frame.bin", "java/frame.bin");

    private StudyArchiveLayout() {}

    static String base(String run, String attempt) {
        require(Identifiers.uuid(run) && Identifiers.uuid(attempt), "archive_identity");
        return "runs/" + run + "/" + attempt + "/";
    }

    static String artifact(String base, String name) {
        if (ARTIFACTS.contains(name)) return base + name;
        require(name.matches("(?:cpp|java)/(?:index\\.json|block-[0-9]+\\.jsonl)|resource-(?:index\\.json|[0-9]+\\.jsonl)"), "archive_entry");
        return base + "observations/" + name;
    }

    static JsonNode document(ObjectMapper json, Path root, String name) throws IOException {
        var path = ExperimentPaths.within(root, name);
        if (!Files.isRegularFile(path) || Files.size(path) > 16L << 20) throw new IOException("archive_document");
        var value = json.readTree(path);
        require(value.isObject(), "archive_document");
        return value;
    }

    static void validate(ObjectMapper json, Path root, Map<String, String> checksums) throws IOException {
        require(checksums.keySet().containsAll(REQUIRED), "archive_required");
        var manifest = document(json, root, "manifest.json");
        require(manifest.path("archive_version").asInt(-1) == 1 && manifest.path("metrics_version").asInt(-1) == 1,
                "archive_version");
        var provenance = manifest.path("provenance");
        var study = provenance.path("study_id").asText();
        var planHash = provenance.path("plan_sha256").asText();
        require(Identifiers.uuid(study) && planHash.matches("[0-9a-f]{64}"), "archive_identity");
        var request = document(json, root, "plan/request.json");
        var resolved = document(json, root, "plan/resolved.json");
        require(request.equals(resolved.path("request")) && planHash.equals(resolved.path("plan_sha256").asText()), "archive_plan");
        var method = document(json, root, "analysis/method.json");
        require(method.path("schema_version").asInt(-1) == 1 && method.path("metrics").asText().equals("benchmark/v1"), "archive_version");
        var inputs = document(json, root, "inputs/index.json");
        require(inputs.path("schema_version").asInt(-1) == 1 && inputs.path("runs").isArray(), "archive_inputs");
        String inputMode = manifest.path("input_mode").asText();
        require(inputMode.equals(inputs.path("runs").isEmpty() ? "analysis_only" : "regenerate"), "archive_inputs");
        verifySchedule(json, root, manifest.path("runs"));
        var summary = document(json, root, "analysis/summary.json");
        require(study.equals(summary.path("study_id").asText()), "archive_identity");
        var expected = new HashSet<>(REQUIRED);
        var knownRuns = new HashSet<String>();
        var knownAttempts = new HashSet<String>();
        int accepted = 0;
        require(manifest.path("runs").isArray() && summary.path("selected").isArray(), "archive_runs");
        var reports = new java.util.HashMap<String, JsonNode>();
        for (var run : manifest.path("runs")) {
            String runId = run.path("id").asText();
            require(Identifiers.uuid(runId) && knownRuns.add(runId) && run.path("attempts").isArray(), "archive_identity");
            boolean selectedRun = false;
            for (var attempt : run.path("attempts")) {
                String attemptId = attempt.path("id").asText();
                String base = base(runId, attemptId);
                require(knownAttempts.add(attemptId), "archive_identity");
                expected.addAll(Set.of(base + "status.json", base + "events.jsonl", base + "resources.jsonl"));
                var status = document(json, root, base + "status.json");
                require(status.equals(attempt) && status.path("files").isObject(), "archive_status");
                var fileIndex = status.path("files");
                for (String name : fileIndex.propertyNames()) {
                    String location = artifact(base, name);
                    require(location.equals(fileIndex.path(name).asText()) && expected.add(location), "archive_entry");
                }
                if (!status.path("selected").asBoolean()) continue;
                require(!selectedRun && status.path("phase").asText().equals("complete")
                        && status.path("validity").asText().equals("valid"), "archive_status");
                reports.put(attemptId, selectedReport(json, root, checksums, fileIndex, study, runId, attemptId));
                selectedRun = true;
                accepted++;
            }
        }
        require(checksums.keySet().equals(expected) && knownRuns.size() == summary.path("runs").asInt(-1)
                && knownAttempts.size() == summary.path("attempts").asInt(-1) && accepted == summary.path("accepted_runs").asInt(-1)
                && accepted == summary.path("selected").size(), "archive_summary");
        for (var report : summary.path("selected")) {
            require(report.path("report").equals(reports.remove(report.path("attempt_id").asText())), "archive_summary");
        }
        require(reports.isEmpty(), "archive_summary");
    }

    private static void verifySchedule(ObjectMapper json, Path root, JsonNode requests) throws IOException {
        require(requests.isArray(), "archive_runs");
        var input = ExperimentPaths.within(root, "plan/schedule.jsonl");
        try (var stream = Files.newBufferedReader(input)) {
            for (var run : requests) {
                String line = stream.readLine();
                require(line != null && line.length() <= 65536, "archive_schedule");
                var row = json.readTree(java.util.Objects.requireNonNull(line));
                require(run.path("id").equals(row.path("run_id")) && run.path("ordinal").equals(row.path("ordinal"))
                        && run.path("repeat_index").equals(row.path("repeat_index"))
                        && run.path("parameters").equals(row.path("parameters")), "archive_schedule");
            }
            require(stream.readLine() == null, "archive_schedule");
        }
    }

    private static JsonNode selectedReport(ObjectMapper json, Path root, Map<String, String> checksums, JsonNode files,
                                           String study, String run, String attempt) throws IOException {
        for (String name : Set.of("result.json", "before.json", "after.json", "plan.json", "events.json", "report.json", "summary.json"))
            require(files.has(name), "archive_required");
        var result = document(json, root, files.path("result.json").asText());
        var planPath = files.path("plan.json").asText();
        var execution = document(json, root, planPath);
        var manifest = execution.path("manifest");
        var selected = manifest.path("runs").path(execution.path("repeat").asInt(-1));
        require(result.path("clean").asBoolean() && result.path("status").asText().equals("complete")
                && attempt.equals(result.path("attempt_id").asText()) && result.path("plan").asText().equals(checksums.get(planPath))
                && study.equals(manifest.path("study_id").asText()) && run.equals(selected.path("run_id").asText())
                && attempt.equals(selected.path("attempt_id").asText())
                && Contract.digest(manifest.path("plan")).equals(manifest.path("plan_sha256").asText()), "archive_status");
        var report = document(json, root, files.path("report.json").asText());
        var summary = document(json, root, files.path("summary.json").asText());
        require(report.path("valid").asBoolean() && report.equals(summary.path("report"))
                && summary.path("inputs_sha256").equals(selected.path("inputs_sha256")), "archive_report");
        for (String role : Set.of("cpp", "java")) {
            if (role.equals("cpp") && manifest.path("request").path("placement").asText().equals("in_process")) continue;
            verifyIndex(json, root, checksums, files, role + "/index.json", role + "/block-");
        }
        if (files.has("resource-index.json")) verifyIndex(json, root, checksums, files, "resource-index.json", "resource-");
        return report;
    }

    private static void verifyIndex(ObjectMapper json, Path root, Map<String, String> checksums, JsonNode files,
                                    String indexName, String prefix) throws IOException {
        require(files.has(indexName), "archive_required");
        var index = document(json, root, files.path(indexName).asText());
        require(index.path("blocks").isArray() && index.path("missing").asLong(0) == 0, "archive_block");
        int position = 0;
        for (var block : index.path("blocks")) {
            String name = prefix + position++ + ".jsonl";
            String blockPath = files.path(name).asText();
            require(name.substring(name.lastIndexOf('/') + 1).equals(block.path("name").asText())
                    && block.path("sha256").asText().equals(checksums.get(blockPath))
                    && block.path("bytes").asLong(-1) == Files.size(ExperimentPaths.within(root, blockPath))
                    && block.path("rows").asLong(-1) > 0, "archive_block");
        }
    }

    static void require(boolean valid, String field) {
        if (!valid) throw new Rejected("integrity", field);
    }
}
