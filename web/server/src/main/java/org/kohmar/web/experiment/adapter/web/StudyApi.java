package org.kohmar.web.experiment.adapter.web;

import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.nio.file.Files;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.jspecify.annotations.Nullable;
import org.kohmar.web.experiment.application.StudyAnalysis;
import org.kohmar.web.experiment.application.StudyArchives;
import org.kohmar.web.experiment.application.StudyCommands;
import org.kohmar.web.experiment.application.StudyFiles;
import org.kohmar.web.experiment.application.StudyObservations;
import org.kohmar.web.experiment.application.StudyPlanner;
import org.kohmar.web.experiment.application.StudyReportExports;
import org.kohmar.web.experiment.application.StudyStand;
import org.kohmar.web.experiment.application.StudyViews;
import org.kohmar.web.experiment.domain.ExperimentId;
import org.kohmar.web.experiment.domain.JobKey;
import org.kohmar.web.experiment.domain.CodecFormat;
import org.kohmar.web.experiment.domain.Study;
import org.kohmar.web.experiment.domain.Study.ArchiveId;
import org.kohmar.web.experiment.domain.Study.AttemptId;
import org.kohmar.web.experiment.domain.Study.FileId;
import org.kohmar.web.experiment.domain.Study.Phase;
import org.kohmar.web.experiment.domain.Study.Rejected;
import org.kohmar.web.experiment.domain.Study.RunId;
import org.kohmar.web.experiment.domain.StudyQuota;
import org.kohmar.web.experiment.domain.Transport;
import org.kohmar.web.shared.adapter.web.Access;
import org.kohmar.web.shared.adapter.web.BrowserUser;
import org.kohmar.web.shared.domain.Identifiers;
import org.kohmar.web.shared.domain.ValuedEnum;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;
import org.springframework.web.servlet.mvc.method.annotation.StreamingResponseBody;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

@RestController
@RequestMapping("/api/experiments/interaction")
class StudyApi {
    private final StudyPlanner planner;
    private final StudyStand stand;
    private final StudyViews views;
    private final StudyAnalysis analysis;
    private final StudyObservations observations;
    private final StudyReportExports exports;
    private final StudyArchives archives;
    private final StudyStreams streams;
    private final StudyCommands commands;
    private final StudyFiles files;
    private final ObjectMapper json;
    private final Access access;
    private final List<String> users;

    StudyApi(StudyPlanner planner, StudyStand stand, StudyViews views, StudyCommands commands, StudyFiles files,
             StudyAnalysis analysis, StudyObservations observations, StudyReportExports exports, StudyArchives archives,
             ObjectMapper json, Access access,
             StudyStreams streams,
             @Value("${kohmar.interaction.users:}") List<String> users) {
        this.planner = planner;
        this.stand = stand;
        this.views = views;
        this.analysis = analysis;
        this.observations = observations;
        this.exports = exports;
        this.archives = archives;
        this.streams = streams;
        this.commands = commands;
        this.files = files;
        this.json = json;
        this.access = access;
        this.users = users;
    }

    @ModelAttribute
    void authorize(@BrowserUser String user, HttpServletRequest request) {
        if (!request.isSecure()) throw new Rejected("forbidden", "https");
        if (request.getRequestURI().endsWith("/capabilities") && request.getMethod().equals("GET")) return;
        if (!users.contains(user)) throw new Rejected("forbidden", "stand_profile");
        if (!request.getMethod().equals("GET") && !access.account(user).operator())
            throw new Rejected("forbidden", "operator");
    }

    @ExceptionHandler
    ResponseEntity<Map<String, String>> reject(Rejected rejection) {
        int status = switch (rejection.reason) {
            case "missing" -> 404;
            case "forbidden" -> 403;
            case "conflict" -> 409;
            case "quota" -> 429;
            case "size" -> 413;
            case "unavailable" -> 503;
            case "integrity" -> 422;
            default -> 400;
        };
        return ResponseEntity.status(status).body(Map.of("reason", rejection.reason, "field", rejection.field));
    }

    @GetMapping("/capabilities")
    JsonNode capabilities(@BrowserUser String user) {
        boolean allowed = users.contains(user);
        boolean available = allowed && stand.available();
        var result = json.createObjectNode().put("available", available)
                .put("operator", allowed && access.account(user).operator())
                .put("reason", !allowed ? "stand_forbidden" : available ? "ok" : "agents_unavailable");
        result.putArray("actions").add("preview").add("create").add("start").add("cancel").add("delete").add("stream")
                .add("pause").add("resume").add("reproduce").add("derive");
        if (allowed) {
            result.putArray("stands").add("local-test");
            var variants = result.putArray("variants");
            for (var transport : Transport.values()) {
                boolean installed = stand.available(transport, false);
                boolean nodes = installed && stand.available(transport, true);
                var entry = variants.addObject().put("adapter", transport.value()).put("codec", transport.codec())
                        .put("protocol", transport.protocol()).put("security", transport.nativeCall() ? "agent_process"
                                : transport == Transport.ZMQ ? "curve"
                                : List.of(Transport.QUIC, Transport.RABBIT, Transport.KAFKA, Transport.NATS).contains(transport) ? "mtls13"
                                : transport.local() && !transport.grpc() ? "same_uid" : "mtls")
                        .put("ack", transport.nativeCall() ? "local" : "handler")
                        .put("available", installed && available).put("nodes", installed && nodes)
                        .put("reason", !installed ? "adapter_not_installed" : available ? "ok" : "agents_unavailable");
                entry.set("profiles", json.valueToTree(transport.profiles()));
                if (transport.nativeCall()) {
                    entry.put("client", "java").put("callee", "cpp").put("level", "native");
                    entry.putArray("directions").add("java_native");
                } else {
                    entry.put("client", "cpp").put("server", "java").put("level", "transport");
                    entry.putArray("directions").add("cpp_to_java").add("java_to_cpp");
                }
            }
            result.set("example", json.readTree(planner.example()));
            result.set("scenario_catalog", json.readTree(planner.scenarioCatalog()));
            var codecs = result.putObject("codecs");
            codecs.set("example", json.readTree(planner.codecExample()));
            var formats = codecs.putArray("formats");
            for (var format : CodecFormat.values()) {
                boolean local = stand.available(format);
                formats.addObject().put("id", format.value()).put("codec", format.codec())
                        .put("available", local).put("reason", local ? "ok" : "codec_not_installed");
            }
            boolean paired = formats.valueStream().filter(item -> {
                var id = item.path("id").asText();
                return id.equals(CodecFormat.JSON.value()) || id.equals(CodecFormat.PROTOBUF.value());
            })
                    .allMatch(item -> item.path("available").asBoolean());
            codecs.putObject("paired").put("available", paired).put("reason", paired ? "ok" : "codec_not_installed");
            var limits = result.putObject("limits").put("active_stands", 1).put("retention_days", 30)
                    .put("seconds", 80).put("payload_bytes", 7600);
            limits.set("owner", json.valueToTree(StudyQuota.OWNER));
            limits.set("service", json.valueToTree(StudyQuota.SERVICE));
        }
        return result;
    }

    private static byte[] body(HttpServletRequest request) throws IOException {
        return request.getInputStream().readNBytes(65537);
    }

    @PostMapping(value = "/preview", consumes = MediaType.APPLICATION_JSON_VALUE)
    JsonNode preview(HttpServletRequest request) throws IOException {
        var preview = planner.preview(body(request));
        var result = json.createObjectNode().put("plan_sha256", preview.hash()).put("runs", preview.runs())
                .put("seconds", preview.seconds()).put("reserved_bytes", Long.toString(preview.bytes()))
                .put("available", stand.available(preview));
        result.set("plan", json.readTree(preview.normalized()));
        var matrix = preview.matrix();
        var limits = result.path("plan").path("settings").path("quotas");
        long startup = limits.path("startup_s").asLong() * preview.runs();
        long cleanup = limits.path("stop_s").asLong() * preview.runs();
        result.put("candidates", matrix.variants().size() + matrix.excluded().size())
                .put("combinations", matrix.variants().size()).put("messages", Long.toString(matrix.messages()))
                .put("fingerprint", preview.fingerprint()).put("max_attempts", Study.MAX_ATTEMPTS)
                .put("startup_s", startup).put("cleanup_s", cleanup)
                .put("recovery_s", limits.path("deadline_s").asLong() * preview.runs())
                .put("retry_s", (preview.seconds() + startup + cleanup) * (Study.MAX_ATTEMPTS - 1));
        result.set("proof", json.readTree(preview.proof()));
        result.set("exclusions", json.valueToTree(matrix.excluded()));
        result.set("order", json.valueToTree(matrix.order()));
        return result;
    }

    private static UUID token(HttpServletRequest request) {
        String value = request.getHeader("Idempotency-Key");
        if (value == null || !Identifiers.uuid(value)) throw new Rejected("invalid", "key");
        return UUID.fromString(value);
    }

    private static long version(HttpServletRequest request) {
        String value = request.getHeader("If-Match");
        if (value == null || !value.matches("[1-9][0-9]{0,16}")) throw new Rejected("invalid", "version");
        return Long.parseLong(value);
    }

    private static UUID uuid(String value) {
        if (!Identifiers.uuid(value)) throw Rejected.missing();
        return UUID.fromString(value);
    }

    private static JobKey key(String owner, String id) {
        return new JobKey(owner, new ExperimentId(uuid(id)));
    }

    private static void page(int offset, int limit) {
        if (offset < 0 || limit < 1 || limit > 50) throw new Rejected("invalid", "page");
    }

    @PostMapping(value = "/studies", consumes = MediaType.APPLICATION_JSON_VALUE)
    JsonNode create(@BrowserUser String user, HttpServletRequest request) throws IOException {
        return json.readTree(views.card(commands.create(user, token(request), planner.preview(body(request)))));
    }

    @GetMapping("/studies")
    List<JsonNode> history(@BrowserUser String user, @RequestParam(defaultValue = "0") int offset,
                           @RequestParam(defaultValue = "20") int limit) {
        page(offset, limit);
        return views.history(user, offset, limit).stream().map(json::readTree).toList();
    }

    @GetMapping("/comparisons")
    ResponseEntity<byte[]> compare(@BrowserUser String user, @RequestParam String control, @RequestParam List<String> candidate,
                                   @RequestParam(defaultValue = "architecture") String mode, @RequestParam(defaultValue = "") String factor,
                                   @RequestParam @Nullable Integer payloadBytes, @RequestParam @Nullable Integer offeredRate,
                                   @RequestParam(defaultValue = "rtt_p50_ns") String metric,
                                   @RequestParam(defaultValue = "json") String format) {
        var selection = ValuedEnum.fromValue(StudyAnalysis.Mode.class, mode).orElseThrow(() -> new Rejected("invalid", "mode"));
        var export = ValuedEnum.fromValue(StudyReportExports.Format.class, format)
                .orElseThrow(() -> new Rejected("invalid", "format"));
        var measure = ValuedEnum.fromValue(StudyAnalysis.Metric.class, metric).orElseThrow(() -> new Rejected("invalid", "metric"));
        var report = analysis.compare(key(user, control), candidate.stream().map(id -> key(user, id)).toList(),
                selection, factor, new StudyAnalysis.Filter(payloadBytes, offeredRate), measure);
        var response = ResponseEntity.ok().contentType(MediaType.parseMediaType(export.mediaType()));
        if (export != StudyReportExports.Format.JSON)
            response.header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=benchmark-comparison." + export.value());
        return response.body(exports.render(report, export));
    }

    @GetMapping(value = "/studies/{id}/stream", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    SseEmitter stream(@BrowserUser String user, @PathVariable String id) {
        return streams.open(key(user, id));
    }

    @GetMapping("/studies/{id}")
    JsonNode card(@BrowserUser String user, @PathVariable String id) {
        return json.readTree(views.card(key(user, id)));
    }

    @PutMapping(value = "/studies/{id}", consumes = MediaType.APPLICATION_JSON_VALUE)
    JsonNode edit(@BrowserUser String user, @PathVariable String id, HttpServletRequest request) throws IOException {
        commands.revise(key(user, id), version(request), planner.preview(body(request)));
        return card(user, id);
    }

    @PostMapping("/studies/{id}/start")
    JsonNode start(@BrowserUser String user, @PathVariable String id, HttpServletRequest request) throws IOException {
        String hash = request.getHeader("X-Plan-SHA256");
        if (hash == null || !hash.matches("[a-f0-9]{64}")) throw new Rejected("invalid", "plan_sha256");
        if (request.getInputStream().read() != -1) throw new Rejected("invalid", "body");
        commands.start(key(user, id), token(request), version(request), hash);
        return card(user, id);
    }

    @PostMapping("/studies/{id}/pause")
    JsonNode pause(@BrowserUser String user, @PathVariable String id, HttpServletRequest request) throws IOException {
        if (request.getInputStream().read() != -1) throw new Rejected("invalid", "body");
        commands.pause(key(user, id), token(request));
        return card(user, id);
    }

    @PostMapping("/studies/{id}/resume")
    JsonNode resume(@BrowserUser String user, @PathVariable String id, HttpServletRequest request) throws IOException {
        if (request.getInputStream().read() != -1) throw new Rejected("invalid", "body");
        commands.resume(key(user, id), token(request));
        return card(user, id);
    }

    @PostMapping(value = "/studies/{id}/reproduce", consumes = MediaType.APPLICATION_JSON_VALUE)
    JsonNode reproduce(@BrowserUser String user, @PathVariable String id, HttpServletRequest request,
                       @RequestParam(defaultValue = "reproduce") String relation) throws IOException {
        String fingerprint = request.getHeader("X-Study-Fingerprint");
        if (fingerprint == null || !fingerprint.matches("[a-f0-9]{64}")) throw new Rejected("invalid", "fingerprint");
        var key = commands.reproduce(key(user, id), token(request), relation, fingerprint, planner.preview(body(request)));
        return json.readTree(views.card(key));
    }

    @PostMapping("/studies/{id}/cancel")
    JsonNode cancel(@BrowserUser String user, @PathVariable String id, HttpServletRequest request) throws IOException {
        if (request.getInputStream().read() != -1) throw new Rejected("invalid", "body");
        commands.cancel(key(user, id), token(request));
        return card(user, id);
    }

    @GetMapping("/studies/{id}/runs")
    List<JsonNode> runs(@BrowserUser String user, @PathVariable String id, @RequestParam @Nullable String phase,
                        @RequestParam @Nullable String variant,
                        @RequestParam(defaultValue = "0") int offset, @RequestParam(defaultValue = "20") int limit) {
        page(offset, limit);
        if (phase != null && ValuedEnum.fromValue(Phase.class, phase).isEmpty()) throw new Rejected("invalid", "phase");
        if (variant != null && (variant.isBlank() || variant.length() > 64)) throw new Rejected("invalid", "variant");
        return views.runs(key(user, id), phase, variant, offset, limit).stream().map(json::readTree).toList();
    }

    @GetMapping("/studies/{id}/variants")
    List<JsonNode> variants(@BrowserUser String user, @PathVariable String id) {
        return views.variants(key(user, id)).stream().map(json::readTree).toList();
    }

    @GetMapping("/studies/{id}/runs/{run}")
    JsonNode run(@BrowserUser String user, @PathVariable String id, @PathVariable String run) {
        return json.readTree(views.run(key(user, id), new RunId(uuid(run))));
    }

    @GetMapping("/studies/{id}/runs/{run}/attempts/{attempt}/observations")
    JsonNode observations(@BrowserUser String user, @PathVariable String id, @PathVariable String run, @PathVariable String attempt,
                          @RequestParam(defaultValue = "sender") String kind, @RequestParam(defaultValue = "0") long offset,
                          @RequestParam(defaultValue = "40") int limit) {
        var selected = ValuedEnum.fromValue(StudyObservations.Kind.class, kind)
                .orElseThrow(() -> new Rejected("invalid", "kind"));
        return json.readTree(observations.page(key(user, id), new RunId(uuid(run)), new AttemptId(uuid(attempt)), selected,
                offset, limit));
    }

    @GetMapping("/studies/{id}/runs/{run}/attempts/{attempt}/observations/series")
    JsonNode observationSeries(@BrowserUser String user, @PathVariable String id, @PathVariable String run, @PathVariable String attempt,
                               @RequestParam(defaultValue = "sender") String kind, @RequestParam String metric,
                               @RequestParam(defaultValue = "100") int bins) {
        var selected = ValuedEnum.fromValue(StudyObservations.Kind.class, kind)
                .orElseThrow(() -> new Rejected("invalid", "kind"));
        return json.readTree(observations.series(key(user, id), new RunId(uuid(run)), new AttemptId(uuid(attempt)), selected,
                metric, bins));
    }

    @GetMapping("/studies/{id}/artifacts/{artifact}")
    ResponseEntity<byte[]> download(@BrowserUser String user, @PathVariable String id, @PathVariable String artifact) {
        var file = commands.download(key(user, id), new FileId(uuid(artifact)));
        try {
            return ResponseEntity.ok().contentType(MediaType.APPLICATION_OCTET_STREAM)
                    .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=" + file.name().replace('/', '-'))
                    .body(files.read(file));
        } catch (IOException failure) {
            throw new Rejected("integrity", "artifact");
        }
    }

    @GetMapping("/studies/{id}/archive")
    ResponseEntity<StreamingResponseBody> archive(@BrowserUser String user, @PathVariable String id) {
        var archive = archives.export(key(user, id));
        StreamingResponseBody stream = output -> {
            try { Files.copy(archive.path(), output); }
            finally { Files.deleteIfExists(archive.path()); }
        };
        return ResponseEntity.ok().contentType(MediaType.parseMediaType("application/zip")).contentLength(archive.size())
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=study-" + id + ".zip")
                .header("X-Archive-SHA256", archive.sha256()).body(stream);
    }

    @PostMapping(value = "/archives", consumes = "application/zip")
    JsonNode importArchive(@BrowserUser String user, HttpServletRequest request) throws IOException {
        return json.readTree(archives.importArchive(user, request.getInputStream()));
    }

    @GetMapping("/archives/{archive}")
    JsonNode archived(@BrowserUser String user, @PathVariable String archive) {
        return json.readTree(archives.summary(user, new ArchiveId(uuid(archive))));
    }

    @GetMapping("/archives/{archive}/request")
    JsonNode archivedRequest(@BrowserUser String user, @PathVariable String archive) {
        return json.readTree(archives.request(user, new ArchiveId(uuid(archive))));
    }

    @GetMapping("/archives/{archive}/files")
    ResponseEntity<StreamingResponseBody> archivedFile(@BrowserUser String user, @PathVariable String archive,
                                                       @RequestParam String name) {
        var file = archives.file(user, new ArchiveId(uuid(archive)), name);
        StreamingResponseBody stream = output -> Files.copy(file.path(), output);
        return ResponseEntity.ok().contentType(MediaType.APPLICATION_OCTET_STREAM).contentLength(file.size())
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=" + name.replace('/', '-'))
                .header("X-Artifact-SHA256", file.sha256()).body(stream);
    }

    @DeleteMapping("/studies/{id}")
    Map<String, Boolean> delete(@BrowserUser String user, @PathVariable String id) throws IOException {
        var key = key(user, id);
        files.delete(commands.remove(key));
        commands.deleted(key);
        return Map.of("deleted", true);
    }
}
