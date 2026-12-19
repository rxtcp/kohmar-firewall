package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

class ContractTest {
    private static final Path ROOT = Path.of("../../contracts/benchmark/v1");
    private static final ObjectMapper JSON = new ObjectMapper();

    @Test
    void bothReadersUseTheSamePositiveAndNegativeCases() throws IOException {
        var contract = new Contract(Files.readAllBytes(ROOT.resolve("schema.json")));
        for (var item : JSON.readTree(Files.readAllBytes(ROOT.resolve("cases.json")))) {
            var bytes = item.has("file") ? Files.readAllBytes(ROOT.resolve(item.path("file").asText()))
                    : JSON.writeValueAsBytes(item.path("value"));
            var kind = item.path("kind").asText();
            if (item.has("error")) {
                var failure = assertThrows(IllegalArgumentException.class, () -> contract.read(kind, bytes), item::toString);
                assertThat(failure.getMessage()).as(item.toString()).isEqualTo(item.path("error").asText());
            } else {
                assertThat(contract.read(kind, bytes)).isEqualTo(JSON.readTree(bytes));
            }
        }
    }

    @Test
    void rawLengthIsCheckedBeforeHexEncoding() throws IOException {
        var contract = new Contract(Files.readAllBytes(ROOT.resolve("schema.json")));
        for (int size : new int[]{0, 65535, 65536}) {
            var value = Inputs.message(42, 0, 0, "bytes", size);
            assertThat(value.path("body").path("hex").asText().length()).isEqualTo(2 * size);
            assertThat(contract.read("message", Contract.canonical(value))).isEqualTo(value);
        }
        assertThrows(IllegalArgumentException.class, () -> Inputs.message(42, 0, 0, "bytes", 65537));
    }

    @Test
    void independentInputsMatchReferenceAndRunsExcludeWarmup() throws IOException {
        var contract = new Contract(Files.readAllBytes(ROOT.resolve("schema.json")));
        var original = contract.read("request", Files.readAllBytes(ROOT.resolve("request.json")));
        var profile = contract.read("profile", Files.readAllBytes(ROOT.resolve("profile.json")));
        var plan = contract.resolve(original, profile);
        assertThat(plan).isEqualTo(contract.read("plan", Files.readAllBytes(ROOT.resolve("resolved.json"))));
        var again = contract.resolve(contract.read("request", Contract.canonical(original)), profile);
        assertThat(Contract.digest(plan)).isEqualTo(Contract.digest(again));
        var study = contract.create(original, profile);
        assertThat(study.path("study_id")).isNotEqualTo(contract.create(original, profile).path("study_id"));
        assertThat(study.path("plan_sha256").asText()).isEqualTo(Contract.digest(plan));
        assertThat(study.path("runs").size()).isEqualTo(2);
        var fixture = contract.read("manifest", Files.readAllBytes(ROOT.resolve("manifest.json")));
        for (String key : new String[]{"inputs_sha256", "schedule_sha256", "plan_sha256"})
            assertThat(study.path(key)).isEqualTo(fixture.path(key));
        assertThat(study.path("runs").path(0).path("inputs_sha256"))
                .isNotEqualTo(study.path("runs").path(1).path("inputs_sha256"));
        assertThat(study.path("runs").path(0).path("variant_id"))
                .isEqualTo(fixture.path("runs").path(0).path("variant_id"));
        var minimal = original.deepCopy();
        minimal.remove("fault_profile");
        minimal.remove("resource_profile");
        assertThat(contract.resolve(minimal, profile)).isEqualTo(plan);
        for (var run : study.path("runs")) {
            assertThat(run.path("count").asText()).isEqualTo("100");
        }
        var changed = original.deepCopy();
        ((tools.jackson.databind.node.ObjectNode) changed.path("workload")).put("seed", "43");
        assertThat(Contract.digest(contract.resolve(changed, profile))).isNotEqualTo(Contract.digest(plan));
        for (JsonNode reference : JSON.readTree(Files.readAllBytes(ROOT.resolve("vectors.json")))) {
            long seed = Long.parseUnsignedLong(reference.path("seed").asText());
            int repeat = reference.path("repeat_index").asInt();
            var sample = new Inputs.Sample(seed, repeat, reference.path("corpus").asText(),
                    reference.path("payload_bytes").asInt(), reference.path("count").asInt(), reference.path("rate").asInt());
            for (int i = 0; i < 3; i++)
                assertThat(Long.toUnsignedString(Inputs.word(seed, repeat, i))).isEqualTo(reference.path("words").path(i).asText());
            assertThat(sample.at(0)).isEqualTo(reference.path("first"));
            assertThat(sample.inputsHash()).isEqualTo(reference.path("inputs_sha256").asText());
            assertThat(sample.scheduleHash()).isEqualTo(reference.path("schedule_sha256").asText());
        }
    }
}
