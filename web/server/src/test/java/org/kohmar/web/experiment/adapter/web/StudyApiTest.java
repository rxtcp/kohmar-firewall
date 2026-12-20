package org.kohmar.web.experiment.adapter.web;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.Executors;
import org.assertj.core.api.Assertions;
import org.awaitility.Awaitility;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import org.kohmar.web.PostgresTest;
import org.kohmar.web.experiment.application.StudyAccounting;
import org.kohmar.web.experiment.application.StudyExecution;
import org.kohmar.web.experiment.application.StudyFiles;
import org.kohmar.web.experiment.application.StudyStand;
import org.kohmar.web.experiment.domain.Study;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.context.WebApplicationContext;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@TestPropertySource(properties = {"kohmar.access=src/test/resources/study-access.json", "kohmar.interaction.users=alice,bob,reader",
        "kohmar.interaction.dispatch=false","kohmar.interaction.build=${KOHMAR_TEST_INTERACTION_BUILD:}"})
class StudyApiTest extends PostgresTest {
    private static final String API = "/api/experiments/interaction";
    private static final String LIST = API + "/studies";
    @Autowired
    StudyApiTest(WebApplicationContext context, FilterChainProxy security) {
        mvc = MockMvcBuilders.webAppContextSetup(context).addFilters(security).build();
    }

    @Autowired ObjectMapper mapper;
    private final MockMvc mvc;
    private MockHttpSession session = new MockHttpSession();
    private String csrf = "";
    private String request = "";

    @BeforeEach
    void connect() throws Exception {
        var result = mvc.perform(get("/api/session").secure(true)).andExpect(status().isOk()).andReturn();
        session = (MockHttpSession) Objects.requireNonNull(result.getRequest().getSession(false));
        csrf = mapper.readTree(result.getResponse().getContentAsByteArray()).path("csrf").asText();
        request = Files.readString(Path.of("../../contracts/benchmark/v1/request.json"));
    }

    private JsonNode send(MockHttpServletRequestBuilder query, int code) throws Exception {
        var response = mvc.perform(query.secure(true).session(session).header("X-CSRF-TOKEN", csrf)
                        .contentType("application/json"))
                .andReturn().getResponse();
        assertThat(response.getStatus()).as(response.getContentAsString()).isEqualTo(code);
        return mapper.readTree(response.getContentAsByteArray());
    }

    @Test
    void rootRedirectPreservesStudyIdAfterRestart() throws Exception {
        var query = "?study=" + UUID.randomUUID();
        mvc.perform(get("/" + query).secure(true)).andExpect(status().is3xxRedirection())
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl("/index.html" + query));
    }

    @Test
    void previewAndDraftAreIndependentAndReplayCannotChangeParameters() throws Exception {
        var preview = send(post(API + "/preview").content(request), 200);
        assertThat(preview.path("plan_sha256").asText()).hasSize(64);
        assertThat(preview.path("runs").asInt()).isEqualTo(2);
        String key = UUID.randomUUID().toString();
        var draft = send(post(LIST).header("Idempotency-Key", key).content(request), 200);
        assertThat(draft.path("status").asText()).isEqualTo("draft");
        assertThat(send(post(LIST).header("Idempotency-Key", key).content(request), 200)).isEqualTo(draft);
        var changed = request.replace("\"42\"", "\"43\"");
        send(post(LIST).header("Idempotency-Key", key).content(changed), 409);
        String url = LIST + "/" + draft.path("id").asText();
        send(put(url).header("If-Match", "1").content(changed), 200);
        send(put(url).header("If-Match", "1").content(request), 409);
        assertThat(send(get(url), 200).path("version").asInt()).isEqualTo(2);
        assertThat(send(get(url + "/runs"), 200).size()).isZero();
        send(delete(url), 200);
        send(get(url), 404);
    }

    @Test
    void rejectsForgedStandDuplicateFieldsMissingCsrfAndExcessiveLoad() throws Exception {
        mvc.perform(get(LIST)).andExpect(status().isForbidden());
        send(get(LIST + "?limit=51"), 400);
        send(post(API + "/preview").content(" ".repeat(65537)), 413);
        send(post(LIST).content(request), 400);
        mvc.perform(post(LIST).secure(true).contentType("application/json").content(request))
                .andExpect(status().isForbidden());
        send(post(API + "/preview").content(request.replace("local-test", "../other")), 403);
        send(post(API + "/preview").content(request.replace("\"seed\"", "\"seed\":\"1\",\"seed\"")), 400);
        send(post(API + "/preview").content(request.replace("\"repetitions\": 2", "\"repetitions\": 9000")), 429);
    }

    private void as(String name, String role) {
        var authentication = new UsernamePasswordAuthenticationToken(
                name, "unused", List.of(new SimpleGrantedAuthority(role)));
        session.setAttribute("SPRING_SECURITY_CONTEXT",
                new SecurityContextImpl(authentication));
    }

    private JsonNode draft() throws Exception {
        return send(post(LIST).header("Idempotency-Key", UUID.randomUUID()).content(request), 200);
    }

    private MockHttpServletRequestBuilder start(JsonNode draft, UUID token) {
        return post(LIST + "/" + draft.path("id").asText() + "/start").header("Idempotency-Key", token)
                .header("If-Match", draft.path("version").asLong()).header("X-Plan-SHA256", draft.path("plan_sha256").asText());
    }

    @Test
    void foreignAccountCannotFetchOrMutateDraftAndOnlyOperatorsCanSubmit() throws Exception {
        var draft = draft();
        var url = LIST + "/" + draft.path("id").asText();
        var stream = mvc.perform(get(url + "/stream").secure(true).session(session))
                .andExpect(status().isOk()).andReturn();
        assertThat(stream.getRequest().isAsyncStarted()).isTrue();
        Objects.requireNonNull(stream.getRequest().getAsyncContext()).complete();
        as("bob", "ROLE_OPERATOR");
        assertThat(send(get(LIST), 200).size()).isZero();
        send(get(url), 404);
        send(get(url + "/runs"), 404);
        send(get(url + "/stream"), 404);
        send(get(url + "/runs/" + UUID.randomUUID()), 404);
        send(get(url + "/artifacts/" + UUID.randomUUID()), 404);
        send(start(draft, UUID.randomUUID()), 404);
        send(post(url + "/cancel").header("Idempotency-Key", UUID.randomUUID()), 404);
        send(put(url).header("If-Match", "1").content(request), 404);
        send(delete(url), 404);
        as("reader", "ROLE_OBSERVER");
        send(get(LIST), 200);
        send(post(LIST).header("Idempotency-Key", UUID.randomUUID()).content(request), 403);
        as("alice", "ROLE_OPERATOR");
        send(delete(url), 200);
    }

    @TestFactory
    List<DynamicTest> realStand() throws Exception {
        if (System.getenv("KOHMAR_TEST_INTERACTION_BUILD") == null) return List.of();
        assertThat(send(get(API + "/capabilities"), 200).path("available").asBoolean()).isTrue();
        return List.of(
                DynamicTest.dynamicTest("concurrent start and queue quota", this::concurrentStart),
                DynamicTest.dynamicTest("real primary data and recovery", this::publication),
                DynamicTest.dynamicTest("cancel active groups", this::stopAgents),
                DynamicTest.dynamicTest("durable boundaries and lost acknowledgements", this::recoverPublication),
                DynamicTest.dynamicTest("corruption before registration", this::corruptIntent),
                DynamicTest.dynamicTest("two thousand repeats under one study", this::largeStudy),
                DynamicTest.dynamicTest("paired profiles preserve frozen order", this::pairedProfiles),
                DynamicTest.dynamicTest("competing lease and stale generation", this::concurrentLease),
                DynamicTest.dynamicTest("reproduction and immutable origins", this::reproduction));
    }

    @Autowired JdbcTemplate db;

    private void concurrentStart() throws Exception {
        var first = draft();
        var next = draft();
        var extra = draft();
        var url = LIST + "/" + first.path("id").asText();
        send(post(url + "/start").header("Idempotency-Key", UUID.randomUUID()).header("If-Match", 1)
                .header("X-Plan-SHA256", "0".repeat(64)), 409);
        send(post(url + "/start").header("Idempotency-Key", UUID.randomUUID()).header("If-Match", 2)
                .header("X-Plan-SHA256", first.path("plan_sha256").asText()), 409);
        UUID key = UUID.randomUUID();
        try (var pool = Executors.newVirtualThreadPerTaskExecutor()) {
            var a = pool.submit(() -> send(start(first, key), 200));
            var b = pool.submit(() -> send(start(first, key), 200));
            assertThat(a.get()).isEqualTo(b.get());
        }
        assertThat(send(start(first, key), 200).path("status").asText()).isEqualTo("queued");
        send(start(first, UUID.randomUUID()), 409);
        send(start(next, key), 409);
        send(put(url).header("If-Match", 1).content(request), 409);
        send(delete(url), 409);
        assertThat(send(get(url + "/runs"), 200).size()).isEqualTo(2);
        send(start(next, UUID.randomUUID()), 200);
        assertThat(send(start(extra, UUID.randomUUID()), 429).path("field").asText()).isEqualTo("series");
        var cancel = UUID.randomUUID();
        send(post(url + "/cancel").header("Idempotency-Key", cancel), 200);
        send(post(url + "/cancel").header("Idempotency-Key", cancel), 200);
        send(start(extra, UUID.randomUUID()), 200);
        for (var item : List.of(first, next, extra)) {
            var study = LIST + "/" + item.path("id").asText();
            if (item != first) send(post(study + "/cancel").header("Idempotency-Key", UUID.randomUUID()), 200);
            var runs = send(get(study + "/runs?phase=cancelled"), 200);
            assertThat(runs.size()).isEqualTo(2);
            for (var run : runs) {
                var attempts = run.path("attempts");
                assertThat(attempts.size()).isEqualTo(1);
                assertThat(attempts.path(0).path("started_at").isNull()).isTrue();
            }
            send(delete(study), 200);
        }
    }

    @Autowired StudyExecution worker;
    @Autowired StudyAccounting ledger;
    @Autowired StudyFiles files;
    @Value("${kohmar.data}") Path data;

    private String queueOne() throws Exception {
        String shortInput = request.replace("\"repetitions\": 2", "\"repetitions\": 1")
                .replace("\"warmup_s\": 2", "\"warmup_s\": 0")
                .replace("\"measure_s\": 10", "\"measure_s\": 1")
                .replace("\"drain_s\": 6", "\"drain_s\": 3");
        var study = send(post(LIST).header("Idempotency-Key", UUID.randomUUID()).content(shortInput), 200);
        send(start(study, UUID.randomUUID()), 200);
        return LIST + "/" + study.path("id").asText();
    }

    private void publication() throws Exception {
        String url = queueOne();
        worker.step();
        var study = send(get(url), 200);
        assertThat(study.path("status").asText()).as(study.toString()).isEqualTo("complete");
        assertThat(study.path("summary").path("acknowledged").asText()).isEqualTo("10");
        var run = send(get(url + "/runs"), 200).path(0);
        assertThat(send(get(url + "/runs/" + run.path("id").asText()), 200)).isEqualTo(run);
        var attempt = run.path("attempts").path(0);
        assertThat(attempt.path("validity").asText()).isEqualTo("valid");
        for (String agent : List.of("cpp", "java"))
            assertThat(attempt.path("metrics").path("builds").path(agent).asText()).matches("[0-9a-f]{64}");
        assertThat(db.queryForObject("SELECT acknowledged FROM interaction_attempt WHERE id=?", Long.class,
                UUID.fromString(attempt.path("id").asText()))).isEqualTo(10L);
        var artifacts = attempt.path("files");
        assertThat(artifacts.size()).isGreaterThan(12);
        var first = artifacts.path(0);
        var fileUrl = url + "/artifacts/" + first.path("id").asText();
        as("bob", "ROLE_OPERATOR");
        send(get(fileUrl), 404);
        as("alice", "ROLE_OPERATOR");
        send(get(fileUrl), 200);
        worker.reconcile();
        assertThat(send(get(url), 200)).isEqualTo(study);
        var folder = data.resolve("interaction/published").resolve(attempt.path("id").asText());
        var path = folder.resolve(first.path("name").asText());
        Files.delete(path);
        Path outside = Files.createTempFile(data, "unrelated", ".txt");
        Files.createSymbolicLink(path, outside);
        send(get(fileUrl), 422);
        Files.delete(outside);
        Files.delete(path);
        Files.writeString(folder.resolve(artifacts.path(1).path("name").asText()), "tampered");
        worker.reconcile();
        worker.reconcile();
        assertThat(send(get(url), 200).path("status").asText()).isEqualTo("failed");
        var check = send(get(url + "/runs"), 200).path(0).path("attempts").path(0);
        assertThat(check.path("validity").asText()).isEqualTo("invalid");
        assertThat(check.path("files").path(0).path("state").asText()).isEqualTo("missing");
        assertThat(check.path("files").path(1).path("state").asText()).isEqualTo("corrupt");
        assertThat(check.path("files").size()).isEqualTo(artifacts.size());
        send(delete(url), 200);
        assertThat(folder).doesNotExist();
    }

    private void stopAgents() throws Exception {
        String url = queueOne();
        try (var pool = Executors.newVirtualThreadPerTaskExecutor()) {
            var step = pool.submit(() -> {
                worker.step();
                return true;
            });
            Awaitility.await().atMost(Duration.ofSeconds(40)).until(
                    () -> send(get(url), 200).path("phase").asText().equals("measuring"));
            send(post(url + "/cancel").header("Idempotency-Key", UUID.randomUUID()), 200);
            assertThat(step.get()).isTrue();
        }
        assertThat(send(get(url), 200).path("status").asText()).isEqualTo("cancelled");
        var attempt = send(get(url + "/runs"), 200).path(0).path("attempts").path(0);
        var root = data.resolve("interaction/published").resolve(attempt.path("id").asText());
        var result = mapper.readTree(root.resolve("result.json"));
        assertThat(result.path("clean").asBoolean()).isTrue();
        assertThat(result.path("processes").size()).isEqualTo(2);
        for (var pid : result.path("processes").values()) assertThat(ProcessHandle.of(pid.asLong())).isEmpty();
        assertThat(root.resolve("work")).doesNotExist();
        assertThat(root.resolve("lease")).doesNotExist();
        assertThat(ledger.active()).isEmpty();
        send(delete(url), 200);
    }

    @Autowired StudyStand stand;
    @Autowired TransactionTemplate transactions;

    private static class LostReply extends RuntimeException {}

    private void loseCommitReply(Runnable action) {
        Assertions.assertThatThrownBy(() -> transactions.executeWithoutResult(status -> {
            action.run();
            TransactionSynchronizationManager.registerSynchronization(
                    new TransactionSynchronization() {
                        @Override public void afterCommit() { throw new LostReply(); }
                    });
        })).isInstanceOf(LostReply.class);
    }

    private Study.Work executeWithoutPublishing() throws Exception {
        var work = ledger.claim().orElseThrow();
        stand.execute(work, files.staging(), () -> false, phase -> ledger.progress(work, phase), (ack, dropped) -> ledger.counts(work, ack, dropped));
        return work;
    }

    private void recoverPublication() throws Exception {
        var beforeFiles = queueOne();
        assertThat(ledger.claim()).isPresent();
        worker.reconcile();
        worker.reconcile();
        assertThat(send(get(beforeFiles), 200).path("status").asText()).isEqualTo("interrupted");
        send(delete(beforeFiles), 200);

        var url = queueOne();
        var work = executeWithoutPublishing();
        var result = files.inspect(work);
        assertThat(result.reason()).isEqualTo("ok");
        loseCommitReply(() -> ledger.intent(work, result.files()));
        var index = ledger.intent(work, files.inspect(work).files());
        assertThat(index).hasSize(result.files().size());
        files.publish(work.attempt(), index);
        files.publish(work.attempt(), index);
        assertThat(send(get(url), 200).path("status").asText()).isEqualTo("running");
        assertThat(send(get(url + "/runs"), 200).path(0).path("attempts").path(0).path("files").size()).isZero();

        db.execute("ALTER TABLE interaction_study ADD CONSTRAINT refuse_commit CHECK (status <> 'complete')");
        try {
            Assertions.assertThatThrownBy(worker::reconcile)
                    .isInstanceOf(DataAccessException.class);
            assertThat(ledger.active()).isPresent();
        } finally {
            db.execute("ALTER TABLE interaction_study DROP CONSTRAINT refuse_commit");
        }
        loseCommitReply(() -> {
            try {
                worker.reconcile();
            } catch (IOException error) {
                throw new UncheckedIOException(error);
            }
        });
        var complete = send(get(url), 200);
        assertThat(complete.path("status").asText()).isEqualTo("complete");
        assertThat(ledger.active()).isEmpty();
        ledger.finish(work, "late_failure", null);
        worker.reconcile();
        assertThat(send(get(url), 200)).isEqualTo(complete);
        var attempt = send(get(url + "/runs"), 200).path(0).path("attempts").path(0);
        assertThat(attempt.path("files").size()).isEqualTo(index.size());
        for (int i = 0; i < index.size(); i++)
            assertThat(attempt.path("files").path(i).path("id").asText()).isEqualTo(index.get(i).id().value().toString());
        send(delete(url), 200);

        var afterFiles = queueOne();
        executeWithoutPublishing();
        worker.reconcile();
        worker.reconcile();
        assertThat(send(get(afterFiles), 200).path("summary").path("accepted").asInt()).isEqualTo(1);
        db.update("UPDATE interaction_study SET expires_at=clock_timestamp()-interval '1 day' WHERE id=?",
                UUID.fromString(afterFiles.substring(afterFiles.lastIndexOf('/') + 1)));
        worker.reconcile();
        send(get(afterFiles), 404);
    }

    private void corruptIntent() throws Exception {
        var url = queueOne();
        var work = executeWithoutPublishing();
        var index = ledger.intent(work, files.inspect(work).files());
        files.publish(work.attempt(), index);
        var folder = data.resolve("interaction/published").resolve(work.attempt().value().toString());
        Files.writeString(folder.resolve("cpp/block-0.jsonl"), "{}");
        worker.reconcile();
        var run = send(get(url + "/runs"), 200).path(0).path("attempts").path(0);
        assertThat(run.path("selected").asBoolean()).isFalse();
        assertThat(run.path("validity").asText()).isEqualTo("invalid");
        assertThat(run.path("files").valueStream().anyMatch(f -> f.path("state").asText().equals("corrupt"))).isTrue();
        worker.reconcile();
        send(delete(url), 200);
    }

    @Test
    void codecPreviewHasNoTransportDelaysAndRejectsInvalidSizes() throws Exception {
        var input = Files.readString(Path.of("../../contracts/benchmark/v1/codec/request.json"));
        var result = send(post(API + "/preview").content(input), 200);
        assertThat(result.path("runs").asInt()).isEqualTo(2);
        var plan = result.path("plan");
        assertThat(plan.path("parameters").path("level").asText()).isEqualTo("codec");
        assertThat(plan.path("settings").has("transport")).isFalse();
        assertThat(plan.path("settings").path("batches").asInt()).isEqualTo(9);
        assertThat(plan.path("settings").path("warmup_ms").asInt()).isEqualTo(1000);
        assertThat(send(post(API + "/preview").content(input.replace("[256]", "[127]")), 400)
                .path("field").asText()).contains("payload_bytes");
        var binary = input.replace("\"alert\"", "\"bytes\"");
        var maximum = send(post(API + "/preview").content(binary.replace("[256]", "[65536]")), 200);
        assertThat(maximum.path("order").path(0).path("variant").path("size").asInt()).isEqualTo(65536);
        var overflow = send(post(API + "/preview").content(binary.replace("[256]", "[65537]")), 400);
        assertThat(overflow.path("reason").asText()).isEqualTo("invalid");
        assertThat(overflow.path("field").asText()).contains("payload_bytes");
        send(post(API + "/preview").content(input.replace("K01", "K99")), 400);
        send(post(API + "/preview").content(input.replace("[256]", "[256,256]")), 400);
    }

    @Test
    void pairedCodecsShareAWorkloadAndRejectSwappedIdentifiers() throws Exception {
        var input = Files.readString(Path.of("../../contracts/benchmark/v1/codec/request.json"));
        send(post(API + "/preview").content(input.replace("K01", "K02")), 400);
        send(post(API + "/preview").content(input.replace("json", "protobuf")), 400);
        var both = input.replace("}]", "}, {\"adapter\":\"K02\",\"codec\":\"protobuf\",\"profile\":\"materialized-v1\"}]");
        var preview = send(post(API + "/preview").content(both), 200);
        assertThat(preview.path("runs").asInt()).isEqualTo(4);
        assertThat(preview.path("combinations").asInt()).isEqualTo(2);
        var limit = send(post(API + "/preview").content(both.replace("\"repetitions\": 2", "\"repetitions\": 8")), 200);
        assertThat(limit.path("runs").asInt()).isEqualTo(16);
        var excess = send(post(API + "/preview").content(both.replace("\"repetitions\": 2", "\"repetitions\": 9")), 429);
        assertThat(excess.path("reason").asText()).isEqualTo("quota");
        assertThat(excess.path("field").asText()).isEqualTo("repetitions");
    }

    @TestFactory
    List<DynamicTest> realCodecs() {
        if (System.getenv("KOHMAR_TEST_CODECS") == null) return List.of();
        var tests = new java.util.ArrayList<DynamicTest>();
        tests.add(DynamicTest.dynamicTest("K01 measurements published from both agents", () -> codec("K01", "json")));
        if (System.getenv("KOHMAR_TEST_PROTOBUF") != null)
            tests.add(DynamicTest.dynamicTest("K02 measurements published from both agents", () -> codec("K02", "protobuf")));
        return tests;
    }

    private void codec(String adapter, String codec) throws Exception {
        var input = Files.readString(Path.of("../../contracts/benchmark/v1/codec/request.json"))
                .replace("K01", adapter).replace("json", codec).replace("\"repetitions\": 2", "\"repetitions\": 1");
        var codecs = send(get(API + "/capabilities"), 200).path("codecs");
        var catalog = codecs.path("formats");
        assertThat(codecs.path("paired").path("available").booleanValue())
                .isEqualTo(catalog.valueStream().allMatch(row -> row.path("available").asBoolean()));
        assertThat(catalog.valueStream().filter(row -> row.path("available").asBoolean())
                .map(row -> row.path("id").asText())).contains(adapter);
        var draft = send(post(LIST).header("Idempotency-Key", UUID.randomUUID()).content(input), 200);
        send(start(draft, UUID.randomUUID()), 200);
        worker.step();
        var url = LIST + "/" + draft.path("id").asText();
        var card = send(get(url), 200);
        assertThat(card.path("status").asText()).as(card.toString()).isEqualTo("complete");
        assertThat(card.path("summary").has("acknowledged")).isFalse();
        var attempt = send(get(url + "/runs"), 200).path(0).path("attempts").path(0);
        var report = attempt.path("metrics").path("report");
        assertThat(report.path("codec").asText()).isEqualTo(adapter);
        if (adapter.equals("K02"))
            assertThat(attempt.path("files").valueStream().map(f -> f.path("name").asText())).contains("messages.proto");
        assertThat(report.path("operations").size()).isEqualTo(8);
        assertThat(report.path("valid").asBoolean()).isTrue();
        assertThat(report.has("rtt")).isFalse();
        assertThat(attempt.path("files").valueStream().map(f -> f.path("name").asText()))
                .contains("cpp/block-0.jsonl", "java/block-0.jsonl", "source.json", "cpp/frame.bin", "java/frame.bin");
        send(delete(url), 200);
    }

    private String matrixRequest() {
        return request.replace("[256]", "[256,512]").replace("[10]", "[5,10]")
                .replace("\"repetitions\": 2", "\"repetitions\": 3");
    }

    @Test
    void multipleInputsAreExpandedWithExclusionsBeforeStart() throws Exception {
        var input = matrixRequest().replace("\"devices\": [1]", "\"devices\": [1,2]");
        var plan = send(post(API + "/preview").content(input), 200);
        assertThat(plan.path("runs").asInt()).isEqualTo(12);
        assertThat(plan.path("candidates").asInt()).isEqualTo(8);
        assertThat(plan.path("combinations").asInt()).isEqualTo(4);
        assertThat(plan.path("exclusions").size()).isEqualTo(4);
        assertThat(plan.path("messages").asText()).isEqualTo("900");
        assertThat(plan.path("seconds").asInt()).isEqualTo(228);
        assertThat(plan.path("order").size()).isEqualTo(12);
        assertThat(send(post(API + "/preview").content(input), 200)).isEqualTo(plan);
        send(post(API + "/preview").content(input.replace("[1,2]", "[2]")), 400);
        send(post(API + "/preview").content(input.replace("[5,10]", "[5,5]")), 400);
    }

    private void largeStudy() throws Exception {
        String input = request.replace("\"repetitions\": 2", "\"repetitions\": 2000")
                .replace("\"measure_s\": 10", "\"measure_s\": 1")
                .replace("\"warmup_s\": 2", "\"warmup_s\": 0")
                .replace("\"drain_s\": 6", "\"drain_s\": 3");
        var draft = send(post(LIST).header("Idempotency-Key", UUID.randomUUID()).content(input), 200);
        String url = LIST + "/" + draft.path("id").asText();
        assertThat(send(start(draft, UUID.randomUUID()), 200).path("total").asInt()).isEqualTo(2000);
        var last = send(get(url + "/runs?offset=1999&limit=1"), 200).path(0);
        assertThat(last.path("ordinal").asInt()).isEqualTo(1999);
        assertThat(last.path("repeat_index").asInt()).isEqualTo(1999);
        worker.step();
        var card = send(get(url), 200);
        assertThat(card.path("accepted").asInt()).as(card.toString()).isEqualTo(1);
        assertThat(send(get(url + "/runs?offset=1999&limit=1"), 200).path(0)).isEqualTo(last);
        send(post(url + "/cancel").header("Idempotency-Key", UUID.randomUUID()), 200);
        assertThat(send(get(url), 200).path("summary").path("runs").asInt()).isEqualTo(2000);
        send(delete(url), 200);
    }

    private void pairedProfiles() throws Exception {
        var requestNode = (tools.jackson.databind.node.ObjectNode) mapper.readTree(matrixRequest());
        var variants = requestNode.withArray("variants");
        variants.addObject().put("adapter", "T01").put("codec", "json").put("profile", "controlled");
        String input = requestNode.toString();
        var preview = send(post(API + "/preview").content(input), 200);
        var draft = send(post(LIST).header("Idempotency-Key", UUID.randomUUID()).content(input), 200);
        String url = LIST + "/" + draft.path("id").asText();
        assertThat(send(start(draft, UUID.randomUUID()), 200).path("total").asInt()).isEqualTo(24);
        var first = send(get(url + "/runs?limit=50"), 200);
        assertThat(first.size()).isEqualTo(24);
        for (int i = 0; i < first.size(); i++) {
            var trial = preview.path("order").path(i);
            var expected = trial.path("variant");
            var run = first.path(i);
            assertThat(run.path("repeat_index")).isEqualTo(trial.path("repeat"));
            assertThat(run.path("parameters").path("variants").path(0).path("profile"))
                    .isEqualTo(expected.path("transport"));
            assertThat(run.path("parameters").path("workload").path("payload_bytes").path(0))
                    .isEqualTo(expected.path("size"));
            if (i % 2 == 1) {
                var previous = first.path(i - 1);
                assertThat(run.path("variant_id")).isNotEqualTo(previous.path("variant_id"));
                assertThat(run.path("parameters").path("workload")).isEqualTo(previous.path("parameters").path("workload"));
                assertThat(run.path("repeat_index")).isEqualTo(previous.path("repeat_index"));
            }
        }
        assertThat(send(get(url + "/runs?offset=23&limit=1"), 200).path(0)).isEqualTo(first.path(23));
        send(post(url + "/pause").header("Idempotency-Key", UUID.randomUUID()), 200);
        send(post(url + "/cancel").header("Idempotency-Key", UUID.randomUUID()), 200);
        send(delete(url), 200);
    }

    private void concurrentLease() throws Exception {
        var url = queueOne();
        try (var pool = Executors.newVirtualThreadPerTaskExecutor()) {
            var a = pool.submit(ledger::claim);
            var b = pool.submit(ledger::claim);
            assertThat(a.get().isPresent()).isNotEqualTo(b.get().isPresent());
        }
        var original = ledger.active().orElseThrow();
        db.update("UPDATE interaction_lease SET expires_at=clock_timestamp()-interval '1 second' WHERE generation=?",
                original.generation());
        assertThat(ledger.cancelling(original)).isTrue();
        assertThat(ledger.claim()).isEmpty();
        worker.reconcile();
        var interrupted = send(get(url), 200);
        assertThat(interrupted.path("status").asText()).isEqualTo("interrupted");
        assertThat(interrupted.path("reason").asText()).isEqualTo("lease_expired");
        UUID token = UUID.randomUUID();
        send(post(url + "/resume").header("Idempotency-Key", token), 200);
        send(post(url + "/resume").header("Idempotency-Key", token), 200);
        var replacement = ledger.claim().orElseThrow();
        assertThat(replacement.generation()).isGreaterThan(original.generation());
        assertThat(replacement.attempt()).isNotEqualTo(original.attempt());
        assertThat(replacement.number()).isEqualTo(2);
        ledger.finish(original, "ok", "{}");
        assertThat(ledger.active()).contains(replacement);
        ledger.finish(replacement, "interrupted", null);
        assertThat(send(get(url), 200).path("status").asText()).isEqualTo("failed");
        send(post(url + "/resume").header("Idempotency-Key", UUID.randomUUID()), 409);
        send(delete(url), 200);
    }

    private void reproduction() throws Exception {
        String url = queueOne();
        worker.step();
        var original = send(get(url), 200);
        String input = original.path("request").toString();
        var preview = send(post(API + "/preview").content(input), 200);
        var key = UUID.randomUUID();
        var draft = send(post(url + "/reproduce").header("Idempotency-Key", key)
                .header("X-Study-Fingerprint", preview.path("fingerprint").asText()).content(input), 200);
        assertThat(draft.path("parent_id")).isEqualTo(original.path("id"));
        assertThat(draft.path("id")).isNotEqualTo(original.path("id"));
        assertThat(draft.path("request")).isEqualTo(original.path("request"));
        send(start(draft, UUID.randomUUID()), 200);
        var child = LIST + "/" + draft.path("id").asText();
        var pauseKey = UUID.randomUUID();
        send(post(child + "/pause").header("Idempotency-Key", pauseKey), 200);
        assertThat(ledger.claim()).isEmpty();
        assertThat(send(get(child), 200).path("status").asText()).isEqualTo("paused");
        send(post(child + "/resume").header("Idempotency-Key", UUID.randomUUID()), 200);
        worker.step();
        var reproduced = send(get(child), 200);
        assertThat(reproduced.path("proof")).isEqualTo(original.path("proof"));
        assertThat(reproduced.path("status").asText()).isEqualTo("complete");
        assertThat(send(get(url), 200)).isEqualTo(original);
        var left = send(get(url + "/runs"), 200).path(0);
        var right = send(get(child + "/runs"), 200).path(0);
        assertThat(right.path("id")).isNotEqualTo(left.path("id"));
        assertThat(right.path("variant_id")).isEqualTo(left.path("variant_id"));
        assertThat(right.path("attempts").path(0).path("metrics").path("inputs_sha256"))
                .isEqualTo(left.path("attempts").path(0).path("metrics").path("inputs_sha256"));
        send(delete(url), 409);
        send(delete(child), 200);
        String modified = input.replace("\"42\"", "\"43\"");
        var derived = send(post(API + "/preview").content(modified), 200);
        send(post(url + "/reproduce").header("Idempotency-Key", UUID.randomUUID())
                .header("X-Study-Fingerprint", derived.path("fingerprint").asText()).content(modified), 409);
        var basedOn = send(post(url + "/reproduce?relation=derive").header("Idempotency-Key", UUID.randomUUID())
                .header("X-Study-Fingerprint", derived.path("fingerprint").asText()).content(modified), 200);
        assertThat(basedOn.path("plan_sha256")).isNotEqualTo(original.path("plan_sha256"));
        send(delete(LIST + "/" + basedOn.path("id").asText()), 200);
        send(delete(url), 200);
    }
}
