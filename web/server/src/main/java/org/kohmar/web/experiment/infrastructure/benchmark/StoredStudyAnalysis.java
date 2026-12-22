package org.kohmar.web.experiment.infrastructure.benchmark;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import org.jspecify.annotations.Nullable;
import org.kohmar.web.experiment.application.StudyAnalysis;
import org.kohmar.web.experiment.application.StudyViews;
import org.kohmar.web.experiment.domain.JobKey;
import org.kohmar.web.experiment.domain.Study.Rejected;
import org.kohmar.web.experiment.domain.measurement.PairedEffect;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

@Component
class StoredStudyAnalysis implements StudyAnalysis {
    private static final int PAGE_SIZE = 50;
    private static final int DRAW_COUNT = 10000;
    private static final long ANALYSIS_SEED = 1701;
    private static final List<String> ENVIRONMENT = List.of("revision", "source_sha256", "artifacts", "dependencies",
            "compiler", "compile_sha256", "flags", "java", "jvm", "gc", "qt", "kernel", "os", "cpu", "cores", "affinity",
            "memory", "numa", "cgroup", "virtualization", "images", "network");
    private static final Map<String, Set<String>> FACTORS = Map.of(
            "transport", Set.of("/variants/0/adapter", "/variants/0/profile", "/settings/transport/protocol",
                    "/settings/transport/method", "/settings/transport/poll_ms", "/settings/transport/batch_limit",
                    "/settings/transport/initial_poll", "/settings/transport/missed_tick", "/environment/artifacts/cpp",
                    "/environment/compile_sha256", "/poll_ms"),
            "codec", Set.of("/variants/0/adapter", "/variants/0/codec", "/environment/artifacts/cpp", "/environment/compile_sha256",
                    "/environment/dependencies/libabsl_*", "/environment/dependencies/libprotobuf.so.*",
                    "/environment/dependencies/libutf8_validity.so.*", "/environment/dependencies/libbenchmark_ipc_ring.so*"),
            "payload_bytes", Set.of("/workload/payload_bytes/", "/inputs_sha256"),
            "rate_per_second", Set.of("/workload/rate_per_second/", "/inputs_sha256", "/schedule_sha256"),
            "poll_ms", Set.of("/controls/poll_ms", "/settings/transport/poll_ms", "/poll_ms"));

    private record StudyData(JsonNode request, List<Sample> samples, Map<String, Integer> exclusions) {}
    private record Source(String run, String attempt, String report, int repeat, String adapter, String codec, String profile, int devices,
                          String rateBasis, int bytes, @Nullable Integer rate, @Nullable Long latency, @Nullable Long p95,
                          @Nullable Double usefulRate, @Nullable Double errorPercent, @Nullable Long observationCount) {}
    private record Sample(Source source, String input, String schedule, JsonNode parameters, JsonNode conditions) {}
    private record Difference(String path, JsonNode control, JsonNode candidate) {}

    private final StudyViews views;
    private final ObjectMapper json;
    private final PublishedStudyEvidence evidence;

    StoredStudyAnalysis(StudyViews views, ObjectMapper json, PublishedStudyEvidence evidence) {
        this.views = views;
        this.json = json;
        this.evidence = evidence;
    }

    @Override
    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public String compare(JobKey control, List<JobKey> candidates, Mode mode, String factor, Filter filter, Metric metric) {
        if (candidates.isEmpty() || candidates.size() > 8 || new HashSet<>(candidates).size() != candidates.size()
                || candidates.contains(control)) throw new Rejected("invalid", "studies");
        if (candidates.stream().anyMatch(key -> !key.owner().equals(control.owner()))) throw Rejected.missing();
        if (mode == Mode.SINGLE_FACTOR ? !FACTORS.containsKey(factor) : !factor.isEmpty())
            throw new Rejected("invalid", "factor");
        if (filter.payloadBytes() != null && filter.payloadBytes() < 1
                || filter.offeredRate() != null && filter.offeredRate() < 0) throw new Rejected("invalid", "filter");

        var baselineCard = json.readTree(views.card(control));
        var candidateCards = candidates.stream().map(views::card).map(json::readTree).toList();
        var baseline = study(control, baselineCard, filter, metric);
        var report = json.createObjectNode().put("schema_version", 1).put("control", control.id().value().toString())
                .put("mode", mode.value()).put("factor", factor).put("metric", metric.value());
        report.set("filter", json.valueToTree(filter));
        report.set("control_conditions", baseline.request());
        report.set("control_runs", json.valueToTree(baseline.samples().stream().map(Sample::source).toList()));
        var controlExecution = execution(baseline);
        report.set("control_execution_conditions", json.valueToTree(controlExecution));
        report.set("permitted_differences", json.valueToTree(new TreeSet<>(FACTORS.getOrDefault(factor, Set.of()))));
        var rows = report.putArray("comparisons");
        for (int i = 0; i < candidates.size(); i++) {
            var candidate = candidates.get(i);
            var data = study(candidate, candidateCards.get(i), filter, metric);
            var row = rows.addObject().put("candidate", candidate.id().value().toString());
            compare(row, baseline, data, controlExecution, mode == Mode.SINGLE_FACTOR ? FACTORS.getOrDefault(factor, Set.of()) : Set.of(),
                    candidates.size());
        }
        return report.toString();
    }

    private StudyData study(JobKey key, JsonNode card, Filter filter, Metric metric) {
        var exclusions = new TreeMap<String, Integer>();
        var samples = new ArrayList<Sample>();
        for (int offset = 0, total = card.path("total").asInt(); offset < total; offset += PAGE_SIZE) {
            for (String document : views.runs(key, null, offset, PAGE_SIZE)) {
                var run = json.readTree(document);
                var workload = run.path("parameters").path("workload");
                if (filter.payloadBytes() != null && workload.path("payload_bytes").path(0).asInt() != filter.payloadBytes()
                        || filter.offeredRate() != null && workload.path("rate_per_second").path(0).asInt() != filter.offeredRate())
                    continue;
                var selected = run.path("attempts").valueStream().filter(attempt -> attempt.path("selected").asBoolean()
                        && attempt.path("validity").asText().equals("valid") && attempt.path("phase").asText().equals("complete"))
                        .findFirst();
                if (selected.isEmpty()) {
                    exclusions.merge("no_valid_attempt", 1, Integer::sum);
                    continue;
                }
                var attempt = selected.orElseThrow();
                try { samples.add(sample(key, run, attempt, metric)); }
                catch (Rejected unusable) { exclusions.merge("evidence_" + unusable.reason, 1, Integer::sum); }
            }
        }
        return new StudyData(card.path("request"), List.copyOf(samples), exclusions);
    }

    private Sample sample(JobKey key, JsonNode row, JsonNode attempt, Metric metric) {
        var metrics = attempt.path("metrics");
        var report = evidence.document(attempt, "report.json", 2L << 20);
        var plan = evidence.document(attempt, "plan.json", 8L << 20);
        var manifest = plan.path("manifest");
        var run = manifest.path("runs").path(plan.path("repeat").asInt(-1));
        String input = run.path("inputs_sha256").asText();
        String schedule = run.path("schedule_sha256").asText();
        boolean codec = manifest.path("request").path("level").asText().equals("codec");
        if (codec && schedule.isEmpty()) {
            var ordering = json.createObjectNode();
            ordering.set("batching", manifest.path("plan").path("settings"));
            ordering.set("order_seed", manifest.path("request").path("order_seed"));
            ordering.set("repeat_index", run.path("repeat_index"));
            schedule = Contract.digest(ordering);
        }
        if (!report.equals(metrics.path("report")) || !report.path("valid").asBoolean()
                || !manifest.path("study_id").asText().equals(key.id().value().toString())
                || !run.path("run_id").equals(row.path("id")) || !run.path("attempt_id").equals(attempt.path("id"))
                || !run.path("repeat_index").equals(row.path("repeat_index")) || !run.path("variant_id").equals(row.path("variant_id"))
                || !input.matches("[0-9a-f]{64}") || !input.equals(metrics.path("inputs_sha256").asText())
                || !schedule.matches("[0-9a-f]{64}")) throw new Rejected("integrity", "report");

        var before = evidence.document(attempt, "before.json", 1L << 20);
        var after = evidence.document(attempt, "after.json", 1L << 20);
        var environment = json.createObjectNode();
        for (String field : ENVIRONMENT) {
            if (!before.path(field).equals(after.path(field))) throw new Rejected("integrity", "environment");
            if (before.has(field)) environment.set(field, before.path(field));
        }
        if (!before.path("issues").isEmpty() || !after.path("issues").isEmpty()
                || !environment.path("source_sha256").asText().matches("[0-9a-f]{64}")) throw new Rejected("integrity", "environment");
        var conditions = json.createObjectNode().put("inputs_sha256", input).put("schedule_sha256", schedule)
                .put("schedule_kind", codec ? "codec_batches" : "arrivals");
        conditions.set("settings", manifest.path("plan").path("settings"));
        conditions.set("environment", environment);
        for (String field : List.of("ack", "level", "max_in_flight", "poll_ms")) conditions.set(field, metrics.path(field));
        if (row.path("parameters").path("placement").asText().equals("two_hosts")) {
            var agents = evidence.document(attempt, "result.json", 1L << 20).path("agents");
            var nodes = conditions.putObject("nodes");
            for (String role : List.of("cpp", "java")) {
                var node = agents.path(role).path("node");
                if (!node.path("clean").asBoolean() || !node.path("before").equals(node.path("after")))
                    throw new Rejected("integrity", "nodes");
                nodes.set(role, node.path("before"));
            }
        }
        var params = row.path("parameters");
        var workload = params.path("workload");
        var offered = workload.path("rate_per_second").path(0);
        var variant = params.path("variants").path(0);
        var rtt = report.path("rtt");
        var source = new Source(row.path("id").asText(), attempt.path("id").asText(),
                evidence.artifact(attempt, "report.json").id().value().toString(), row.path("repeat_index").asInt(),
                variant.path("adapter").asText(), variant.path("codec").asText(), variant.path("profile").asText(),
                workload.path("devices").path(0).asInt(1), workload.path("rate_basis").asText("total"),
                workload.path("payload_bytes").path(0).asInt(), offered.isIntegralNumber() ? offered.asInt() : null,
                latency(report, metric), integer(rtt.path("p95")), decimal(report.path("usefulRate")),
                decimal(report.path("errorPercent")), integer(rtt.path("count")));
        return new Sample(source, input, schedule, params, conditions);
    }

    private static @Nullable Long latency(JsonNode report, Metric metric) {
        return switch (metric) {
            case RTT -> integer(report.path("rtt").path("p50"));
            case NATIVE_ARRAY -> integer(report.path("operations").path("array").path("duration").path("p50"));
            case CPP_ENCODE, JAVA_ENCODE -> {
                String language = metric == Metric.CPP_ENCODE ? "cpp" : "java";
                var sample = report.path("operations").valueStream().filter(item -> item.path("language").asText().equals(language)
                        && item.path("operation").asText().equals("encode")).findFirst();
                Double value = sample.isPresent() ? decimal(sample.orElseThrow().path("ns_per_object")) : null;
                yield value == null ? null : Math.round(value);
            }
        };
    }

    private static @Nullable Long integer(JsonNode value) {
        return value.asText().matches("[0-9]{1,18}") ? Long.parseLong(value.asText()) : null;
    }

    private static @Nullable Double decimal(JsonNode value) {
        if (!value.isNumber()) return null;
        double measurement = value.asDouble();
        return Double.isFinite(measurement) && measurement >= 0 ? measurement : null;
    }

    private List<JsonNode> execution(StudyData data) {
        return data.samples().stream().map(sample -> {
            var snapshot = json.createObjectNode();
            for (String field : sample.conditions().propertyNames())
                if (!field.equals("inputs_sha256") && !field.equals("schedule_sha256")) snapshot.set(field, sample.conditions().path(field));
            return (JsonNode) snapshot;
        }).distinct().toList();
    }

    private void compare(ObjectNode output, StudyData control, StudyData candidate, List<JsonNode> controlExecution,
                         Set<String> allowed, int hypotheses) {
        var differences = new ArrayList<Difference>();
        differences("", control.request(), candidate.request(), differences);
        output.set("differences", json.valueToTree(differences));
        output.set("candidate_conditions", candidate.request());
        var candidateExecution = execution(candidate);
        output.set("candidate_execution_conditions", json.valueToTree(candidateExecution));
        output.set("candidate_runs", json.valueToTree(candidate.samples().stream().map(Sample::source).toList()));
        output.set("control_exclusion_reasons", json.valueToTree(control.exclusions()));
        output.set("candidate_exclusion_reasons", json.valueToTree(candidate.exclusions()));
        output.put("control_exclusions", control.exclusions().values().stream().mapToInt(Integer::intValue).sum())
                .put("candidate_exclusions", candidate.exclusions().values().stream().mapToInt(Integer::intValue).sum()).put("pairs", 0);
        if (control.samples().isEmpty() || candidate.samples().isEmpty()) {
            output.put("status", "empty");
            return;
        }
        if (differences.stream().anyMatch(change -> !allowed(change, allowed))) {
            output.put("status", "conditions_differ");
            if (controlExecution.size() == 1 && candidateExecution.size() == 1) {
                var context = new ArrayList<Difference>();
                differences("", controlExecution.getFirst(), candidateExecution.getFirst(), context);
                output.set("execution_differences", json.valueToTree(context));
            }
            return;
        }
        var controlPairs = new TreeMap<String, List<Sample>>();
        var candidatePairs = new TreeMap<String, List<Sample>>();
        for (var sample : control.samples()) add(controlPairs, sample, allowed);
        for (var sample : candidate.samples()) add(candidatePairs, sample, allowed);
        var keys = new TreeSet<>(controlPairs.keySet());
        keys.addAll(candidatePairs.keySet());
        var effects = new ArrayList<PairedEffect.Pair>();
        var execution = new LinkedHashSet<Difference>();
        var references = output.putArray("paired_runs");
        for (String key : keys) {
            var left = controlPairs.getOrDefault(key, List.of());
            var right = candidatePairs.getOrDefault(key, List.of());
            if (left.size() != 1 || right.size() != 1) {
                effects.add(new PairedEffect.Pair(null, null, "unmatched_or_ambiguous"));
            } else {
                var first = left.getFirst();
                var second = right.getFirst();
                var runDifferences = new ArrayList<Difference>();
                differences("", first.conditions(), second.conditions(), runDifferences);
                execution.addAll(runDifferences);
                if (runDifferences.stream().anyMatch(change -> !allowed(change, allowed))) {
                    effects.add(new PairedEffect.Pair(null, null, "execution_conditions_differ"));
                } else {
                    effects.add(new PairedEffect.Pair(first.source().latency(), second.source().latency(), "missing_latency"));
                    var reference = references.addObject();
                    reference.set("control", json.valueToTree(first.source()));
                    reference.set("candidate", json.valueToTree(second.source()));
                }
            }
        }
        var effect = PairedEffect.compare(effects, ANALYSIS_SEED, DRAW_COUNT, hypotheses);
        output.put("status", effect.differences().isEmpty() ? "unpaired" : "paired")
                .put("pairs", effect.differences().size());
        output.set("execution_differences", json.valueToTree(execution));
        output.set("effect", json.valueToTree(effect));
    }

    private static void add(Map<String, List<Sample>> pairs, Sample sample, Set<String> allowed) {
        String key = pairKey(sample.source().repeat(), sample.input(), sample.schedule(), sample.parameters(), allowed);
        pairs.computeIfAbsent(key, ignored -> new ArrayList<>()).add(sample);
    }

    static String pairKey(int repeat, String input, String schedule, JsonNode parameters, Set<String> allowed) {
        var dimensions = ((ObjectNode) parameters).deepCopy();
        var choice = (ObjectNode) dimensions.path("variants").path(0);
        for (String field : List.of("adapter", "codec", "profile"))
            if (allowed.contains("/variants/0/" + field)) choice.remove(field);
        var workload = (ObjectNode) dimensions.path("workload");
        for (String field : List.of("payload_bytes", "rate_per_second"))
            if (allowed.contains("/workload/" + field + "/")) workload.remove(field);
        if (allowed.contains("/controls/poll_ms") && dimensions.path("controls") instanceof ObjectNode controls) {
            controls.remove("poll_ms");
            if (controls.isEmpty()) dimensions.remove("controls");
        }
        return repeat + ":" + (allowed.contains("/inputs_sha256") ? "" : input)
                + ":" + (allowed.contains("/schedule_sha256") ? "" : schedule) + ":" + Contract.digest(dimensions);
    }

    private static boolean allowed(Difference change, Set<String> paths) {
        for (String path : paths) {
            if (path.endsWith("*") && change.path().startsWith(path.substring(0, path.length() - 1))
                    && (change.control().isMissingNode() || change.candidate().isMissingNode())) return true;
            if (path.endsWith("/") ? change.path().startsWith(path) : change.path().equals(path)) return true;
        }
        return false;
    }

    private static void differences(String path, JsonNode left, JsonNode right, List<Difference> output) {
        if (left.equals(right)) return;
        if (left.isObject() && right.isObject()) {
            var names = new TreeSet<>(left.propertyNames());
            names.addAll(right.propertyNames());
            for (String name : names) differences(path + "/" + name, left.path(name), right.path(name), output);
        } else if (left.isArray() && right.isArray()) {
            for (int i = 0; i < Math.max(left.size(), right.size()); i++)
                differences(path + "/" + i, left.path(i), right.path(i), output);
        } else output.add(new Difference(path, left, right));
    }
}
