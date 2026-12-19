package org.kohmar.web.experiment.adapter.web;

import java.io.IOException;
import java.nio.file.Files;
import java.security.Principal;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.kohmar.web.experiment.application.ExperimentOperations;
import org.kohmar.web.experiment.application.ReportReader;
import org.kohmar.web.experiment.domain.Experiment;
import org.kohmar.web.experiment.domain.ExperimentId;
import org.kohmar.web.experiment.domain.ExperimentOptions;
import org.kohmar.web.experiment.domain.JobKey;
import org.kohmar.web.shared.adapter.web.ApiInput;
import org.kohmar.web.shared.domain.Identifiers;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.util.MultiValueMap;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

@RestController
@RequestMapping("/api/experiments")
class ExperimentApi {
    private static final Set<String> FILTERS = Set.of("detector", "alert", "reason", "cell", "observation_id",
            "packet_index", "capture_id", "type");
    private final ExperimentOperations jobs;
    private final ObjectMapper mapper;
    private final ReportReader reader;

    ExperimentApi(ExperimentOperations jobs, ObjectMapper mapper, ReportReader reader) {
        this.reader = reader;
        this.jobs = jobs;
        this.mapper = mapper;
    }

    @GetMapping
    List<Experiment> list(Principal principal) {
        return jobs.list(principal.getName());
    }

    @PostMapping(consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    Experiment submit(Principal principal, @RequestParam String options,
                      @RequestParam MultiValueMap<String, String> fields,
                      @RequestParam("file") List<MultipartFile> files) throws IOException {
        if (options.length() > 4096) throw ApiInput.invalid();
        JsonNode request;
        try {
            request = mapper.readTree(options);
        } catch (tools.jackson.core.JacksonException malformed) {
            throw ApiInput.invalid();
        }
        var paths = fields.getOrDefault("path", List.of());
        if (!request.isObject() || paths.size() != files.size()) throw ApiInput.invalid();
        var uploads = new ArrayList<ExperimentOperations.Upload>();
        for (int index = 0; index < files.size(); ++index) {
            var file = files.get(index);
            uploads.add(new ExperimentOperations.Upload(paths.get(index), file.getSize(), file::getInputStream));
        }
        return jobs.submit(principal.getName(), new ExperimentOptions(
                mapper.convertValue(request, new TypeReference<>() {})), uploads);
    }

    private static JobKey key(Principal principal, String id) {
        if (!Identifiers.uuid(id)) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Experiment unavailable");
        return new JobKey(principal.getName(), new ExperimentId(UUID.fromString(id)));
    }

    private ObjectNode details(ExperimentOperations.Details details) {
        ObjectNode response = mapper.valueToTree(details.job());
        response.set("artifacts", mapper.valueToTree(details.artifacts()));
        if (!details.batch().isEmpty()) response.set("batch", mapper.valueToTree(details.batch()));
        return response;
    }

    @GetMapping("/{id}")
    JsonNode job(Principal principal, @PathVariable String id) throws IOException {
        return details(jobs.view(key(principal, id)));
    }

    @PostMapping("/{id}/cancel")
    JsonNode cancel(Principal principal, @PathVariable String id) throws IOException {
        return details(jobs.cancel(key(principal, id)));
    }

    @PostMapping("/{id}/retry")
    Experiment retry(Principal principal, @PathVariable String id) throws IOException {
        return jobs.retry(key(principal, id));
    }

    @DeleteMapping("/{id}")
    Map<String, Boolean> delete(Principal principal, @PathVariable String id) throws IOException {
        jobs.delete(key(principal, id));
        return Map.of("deleted", true);
    }

    @GetMapping("/{id}/download")
    ResponseEntity<Resource> download(Principal principal, @PathVariable String id, @RequestParam String path)
            throws IOException {
        var file = jobs.artifact(key(principal, id), path);
        return ResponseEntity.ok().contentType(MediaType.APPLICATION_OCTET_STREAM).contentLength(Files.size(file))
                .header(HttpHeaders.CONTENT_DISPOSITION,
                        ContentDisposition.attachment().filename(file.getFileName().toString(),
                                java.nio.charset.StandardCharsets.UTF_8).build().toString())
                .body(new FileSystemResource(file));
    }

    @GetMapping("/{id}/report")
    JsonNode report(Principal principal, @PathVariable String id, @RequestParam String path) throws IOException {
        var file = jobs.artifact(key(principal, id), path);
        if (!path.endsWith(".json") || Files.size(file) > 4 * 1024 * 1024) throw ApiInput.invalid();
        try {
            var report = mapper.readTree(file.toFile());
            if (report != null && (report.isObject() || report.isArray())) return report;
        } catch (tools.jackson.core.JacksonException malformed) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "Report is incomplete or invalid");
        }
        throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "Report is empty");
    }

    @GetMapping("/{id}/rows")
    ReportReader.Page rows(Principal principal, @PathVariable String id, @RequestParam String path,
                  @RequestParam(defaultValue = "0") long offset, @RequestParam(defaultValue = "128") int size,
                  @RequestParam Map<String, String> query) throws IOException {
        if (offset < 0 || size < 1 || size > 256 || !path.endsWith(".jsonl")) throw ApiInput.invalid();
        var filters = new LinkedHashMap<>(query);
        filters.keySet().retainAll(FILTERS);
        var file = jobs.artifact(key(principal, id), path);
        return reader.rows(file, offset, size, filters);
    }
}
