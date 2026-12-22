package org.kohmar.web.experiment.infrastructure.filesystem;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.DigestInputStream;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import org.kohmar.web.experiment.application.StudyFiles;
import org.kohmar.web.experiment.domain.CodecFormat;
import org.kohmar.web.experiment.domain.Study.Artifact;
import org.kohmar.web.experiment.domain.Study.AttemptId;
import org.kohmar.web.experiment.domain.Study.FileId;
import org.kohmar.web.experiment.domain.Study.Work;
import org.kohmar.web.shared.domain.Rejection;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

@Component
class DiskStudyFiles implements StudyFiles {
    private static final List<String> REQUIRED = List.of("result.json", "events.json", "before.json", "after.json", "plan.json");
    private static final List<String> METRICS = List.of("summary.json", "report.json", "sender.json", "polls.jsonl",
            "handler.jsonl", "schema.json");
    private static final List<String> CODEC_FILES = List.of("summary.json", "report.json", "source.json",
            "schema.json", "cpp/frame.bin", "java/frame.bin");
    private final Path data;
    private final ObjectMapper json;

    DiskStudyFiles(@Value("${kohmar.data}") Path data, ObjectMapper json) {
        this.data = data.toAbsolutePath().normalize();
        this.json = json;
    }

    private Path directory(String name) throws IOException {
        try {
            return ExperimentPaths.within(data, "interaction/" + name);
        } catch (Rejection rejected) {
            throw new IOException("unsafe_path", rejected);
        }
    }

    @Override public Path staging() throws IOException {
        return Files.createDirectories(directory("staging"));
    }

    private Path location(AttemptId attempt, boolean published) throws IOException {
        return directory((published ? "published/" : "staging/") + attempt.value());
    }

    private static Path filePath(Path directory, String name) throws IOException {
        Path path;
        try {
            path = ExperimentPaths.within(directory, name);
        } catch (Rejection invalid) {
            throw new IOException("unsafe_path", invalid);
        }
        if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) throw new NoSuchFileException(name);
        if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS) || Files.size(path) > 64L << 20)
            throw new IOException("invalid_file");
        return path;
    }

    private static byte[] bytes(Path directory, String name) throws IOException {
        Path path = filePath(directory, name);
        try (var stream = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)) {
            return stream.readNBytes((64 << 20) + 1);
        }
    }

    private static MessageDigest digest() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException missing) {
            throw new IllegalStateException(missing);
        }
    }

    private static String hash(byte[] data) { return HexFormat.of().formatHex(digest().digest(data)); }

    @Override public boolean busy(AttemptId attempt) {
        try {
            return Files.exists(location(attempt, false).resolve("lease"), LinkOption.NOFOLLOW_LINKS);
        } catch (IOException unsafe) {
            return true;
        }
    }

    private static Artifact describe(AttemptId attempt, Path folder, String name) throws IOException {
        var data = bytes(folder, name);
        return new Artifact(FileId.generate(), attempt, name, data.length, hash(data), "intent");
    }

    private void blocks(AttemptId attempt, Path folder, String role, List<Artifact> files, boolean full) throws IOException {
        String name = role + "/index.json";
        var index = json.readTree(bytes(folder, name));
        files.add(describe(attempt, folder, name));
        if (full && !index.path("missing").asText().equals("0") || !index.path("blocks").isArray())
            throw new IOException("incomplete_journal");
        int position = 0;
        for (var block : index.path("blocks")) {
            String blockName = "block-" + position++ + ".jsonl";
            if (!blockName.equals(block.path("name").asText())) throw new IOException("invalid_index");
            var file = describe(attempt, folder, role + "/" + blockName);
            if (file.size() != block.path("bytes").asLong() || !file.sha256().equals(block.path("sha256").asText()))
                throw new IOException("corrupt_block");
            files.add(file);
        }
    }

    private void resources(AttemptId attempt, Path folder, List<Artifact> files) throws IOException {
        String name = "resource-index.json";
        var index = json.readTree(bytes(folder, name));
        if (index.path("schema_version").asInt() != 1 || !index.path("blocks").isArray() || index.path("blocks").size() > 1024)
            throw new IOException("resource_index");
        files.add(describe(attempt, folder, name));
        int position = 0;
        long rows = 0;
        for (var block : index.path("blocks")) {
            String expected = "resource-" + position++ + ".jsonl";
            if (!expected.equals(block.path("name").asText()) || block.path("rows").asLong() <= 0)
                throw new IOException("resource_block");
            var file = describe(attempt, folder, expected);
            if (file.size() > 2L << 20 || file.size() != block.path("bytes").asLong()
                    || !file.sha256().equals(block.path("sha256").asText())) throw new IOException("resource_block");
            rows = Math.addExact(rows, block.path("rows").asLong());
            files.add(file);
        }
        if (rows != index.path("rows").asLong(-1)) throw new IOException("resource_index");
    }

    @Override public Outcome inspect(Work work) throws IOException {
        var attempt = work.attempt();
        Path target = location(attempt, true);
        Path folder = Files.exists(target) ? target : location(attempt, false);
        var files = new ArrayList<Artifact>();
        try {
            for (String name : REQUIRED) files.add(describe(attempt, folder, name));
            var outcome = json.readTree(bytes(folder, "result.json"));
            var plan = bytes(folder, "plan.json");
            var execution = json.readTree(plan);
            var manifest = json.readTree(work.manifest());
            if (!outcome.path("clean").asBoolean() || !outcome.path("attempt_id").asText().equals(attempt.value().toString())
                    || outcome.path("generation").asLong() != work.generation()
                    || !hash(plan).equals(outcome.path("plan").asText())
                    || !manifest.equals(execution.path("manifest"))
                    || execution.path("repeat").asInt(-1) != work.repeat()) throw new IOException("identity");
            for (JsonNode pid : outcome.path("processes").values())
                if (ProcessHandle.of(pid.asLong()).isPresent()) throw new IOException("live_agent");
            boolean network = manifest.path("request").path("scenario").path("id").asText().equals("S08");
            var scenario = manifest.path("request").path("scenario");
            boolean endurance = scenario.path("id").asText().equals("S10");
            String duration = scenario.path("duration_profile").asText();
            boolean longRun = endurance && !duration.equals("pilot");
            if (endurance && Files.isRegularFile(folder.resolve("resource-index.json"), LinkOption.NOFOLLOW_LINKS))
                resources(attempt, folder, files);
            if (network && Files.isRegularFile(folder.resolve("network.json"), LinkOption.NOFOLLOW_LINKS)) {
                var evidence = json.readTree(bytes(folder, "network.json"));
                if (!evidence.path("clean").asBoolean() || !evidence.path("profile").equals(manifest.path("request").path("fault_profile")))
                    throw new IOException("network_identity");
                files.add(describe(attempt, folder, "network.json"));
            }
            if (!outcome.path("status").asText().equals("complete")) {
                if (manifest.path("request").path("scenario").path("id").asText().equals("S07")
                        && Files.isRegularFile(folder.resolve("fault.json"), LinkOption.NOFOLLOW_LINKS)) {
                    var fault = json.readTree(bytes(folder, "fault.json"));
                    if (execution.path("attempt_number").asInt(-1) != work.number()
                            || !fault.path("attempt_id").equals(outcome.path("attempt_id"))
                            || !fault.path("generation").equals(outcome.path("generation"))
                            || !manifest.path("request").path("fault_profile").asText().equals(
                                "stop_" + fault.path("target").asText() + "_" + fault.path("phase").asText()))
                        throw new IOException("fault_identity");
                    files.add(describe(attempt, folder, "fault.json"));
                }
                if (outcome.has("complete") && !outcome.path("complete").asBoolean()) {
                    for (String role : List.of("cpp", "java")) {
                        if (Files.isRegularFile(folder.resolve(role + "/index.json"), LinkOption.NOFOLLOW_LINKS))
                            blocks(attempt, folder, role, files, false);
                    }
                }
                String reason = outcome.path("reason").asText();
                return new Outcome(reason.matches("[a-z_0-9]{1,80}") ? reason : "agent_failed", null, files);
            }
            var request = manifest.path("request");
            boolean codec = request.path("level").asText().equals("codec");
            String adapter = request.path("variants").path(0).path("adapter").asText();
            if (codec && adapter.equals("K02"))
                files.add(describe(attempt, folder, "messages.proto"));
            if (codec && adapter.equals("K05"))
                files.add(describe(attempt, folder, "messages.fbs"));
            if (codec && adapter.equals("K06"))
                files.add(describe(attempt, folder, "messages.capnp"));
            if (codec && adapter.equals("K07"))
                files.add(describe(attempt, folder, "binary-v1.json"));
            if (!codec && manifest.path("request").path("variants").path(0).path("codec").asText().equals("protobuf")) {
                files.add(describe(attempt, folder, "messages.proto"));
                files.add(describe(attempt, folder, "transport.proto"));
                if (adapter.equals("T05") || adapter.equals("T13"))
                    files.add(describe(attempt, folder, "service.proto"));
                if (adapter.equals("T17"))
                    files.add(describe(attempt, folder, "unary.proto"));
                if (List.of("T10", "T20", "T21", "T22").contains(adapter))
                    files.add(describe(attempt, folder, "broker.json"));
            }
            boolean nativeCall = manifest.path("request").path("placement").asText().equals("in_process");
            for (String name : nativeCall ? List.of("report.json", "summary.json") : codec ? CODEC_FILES : METRICS) {
                String filename = longRun && name.endsWith(".jsonl") ? name + ".gz" : name;
                files.add(describe(attempt, folder, filename));
            }
            for (String role : nativeCall ? List.of("java") : List.of("cpp", "java")) blocks(attempt, folder, role, files, true);
            var summary = json.readTree(bytes(folder, "summary.json"));
            if (!summary.path("plan_sha256").equals(manifest.path("plan_sha256"))
                    || !summary.path("inputs_sha256").equals(manifest.path("runs").path(work.repeat()).path("inputs_sha256"))
                    || !summary.path("report").path("valid").asBoolean()
                    || !summary.path("report").equals(json.readTree(bytes(folder, "report.json"))))
                throw new IOException("metrics");
            if (network && (!summary.path("network").path("profile").equals(manifest.path("request").path("fault_profile"))
                    || files.stream().noneMatch(file -> file.name().equals("network.json")))) throw new IOException("network_metrics");
            var durationReport = summary.path("endurance");
            if (endurance && (!durationReport.path("profile").asText().equals(duration)
                    || files.stream().noneMatch(file -> file.name().equals("resource-index.json")))) throw new IOException("resource_metrics");
            if (longRun && (!summary.path("trace_format").asText().equals("gzip-jsonl")
                    || durationReport.path("observed_ns").asLong() < manifest.path("request").path("timing").path("measure_s").asLong() * 1_000_000_000L))
                throw new IOException("duration_incomplete");
            if (codec) verifyCodec(folder, files, summary, manifest);
            var passport = json.readTree(bytes(folder, "before.json"));
            if (summary instanceof ObjectNode metrics) {
                metrics.set("builds", passport.path("artifacts"));
                metrics.set("revision", passport.path("revision"));
                metrics.set("dirty", passport.path("dirty"));
            }
            return new Outcome("ok", summary.toString(), files);
        } catch (JacksonException invalid) {
            throw new IOException("invalid_document", invalid);
        }
    }

    private static String checksum(List<Artifact> files, String name) throws IOException {
        return files.stream().filter(file -> file.name().equals(name)).map(Artifact::sha256)
                .findFirst().orElseThrow(() -> new IOException("missing_artifact"));
    }

    private void verifyCodec(Path folder, List<Artifact> files, JsonNode summary, JsonNode manifest) throws IOException {
        var report = summary.path("report");
        var adapter = manifest.path("request").path("variants").path(0).path("adapter");
        var input = checksum(files, "source.json");
        int operations = CodecFormat.require(adapter.asText()).operations();
        if (!adapter.equals(report.path("codec")) || !summary.path("inputs_sha256").asText().equals(input)
                || report.path("operations").size() != 2 * operations || report.has("rtt"))
            throw new IOException("codec_report");
        for (String role : List.of("cpp", "java")) {
            var index = json.readTree(bytes(folder, role + "/index.json"));
            String other = role.equals("java") ? "cpp" : "java";
            if (!index.path("decoded_from").asText().equals(other)
                    || !index.path("source_sha256").asText().equals(input)
                    || !index.path("frame_sha256").asText().equals(checksum(files, role + "/frame.bin"))
                    || !index.path("peer_sha256").asText().equals(checksum(files, other + "/frame.bin"))
                    || index.path("blocks").size() != 1 || index.path("blocks").path(0).path("rows").asInt() != 10 * operations)
                throw new IOException("codec_index");
        }
    }

    private static byte[] verify(Path folder, Artifact file) throws IOException {
        var data = bytes(folder, file.name());
        if (data.length != file.size() || !hash(data).equals(file.sha256())) throw new IOException("corrupt");
        return data;
    }

    @Override public void publish(AttemptId attempt, List<Artifact> indexed) throws IOException {
        if (indexed.isEmpty()) throw new IOException("missing_intent");
        var target = location(attempt, true);
        var source = location(attempt, false);
        if (!Files.exists(target)) {
            for (var file : indexed) verify(source, file);
            Files.createDirectories(target.getParent());
            Files.move(source, target, StandardCopyOption.ATOMIC_MOVE);
        }
        for (var file : indexed) verify(target, file);
    }

    @Override public byte[] read(Artifact file) throws IOException {
        return verify(location(file.attempt(), true), file);
    }

    @Override public void transfer(Artifact file, OutputStream target) throws IOException {
        var path = filePath(location(file.attempt(), true), file.name());
        if (file.size() != Files.size(path)) throw new IOException("corrupt");
        var digest = digest();
        try (var stream = new DigestInputStream(Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS), digest)) {
            Storage.copyExactly(stream, target, file.size());
        }
        if (!HexFormat.of().formatHex(digest.digest()).equals(file.sha256())) throw new IOException("corrupt");
    }

    @Override public Optional<String> damage(Artifact file) {
        try {
            read(file);
            return Optional.empty();
        } catch (NoSuchFileException missing) {
            return Optional.of("missing");
        } catch (IOException corrupt) {
            return Optional.of("corrupt");
        }
    }

    @Override public void delete(List<AttemptId> attempts) throws IOException {
        for (var attempt : attempts) {
            if (busy(attempt)) throw new IOException("leased");
            for (boolean published : List.of(true, false)) {
                var folder = location(attempt, published);
                if (!Files.exists(folder)) continue;
                try (var paths = Files.walk(folder)) {
                    for (var path : paths.sorted(Comparator.reverseOrder()).toList()) Files.deleteIfExists(path);
                }
            }
        }
    }
}
