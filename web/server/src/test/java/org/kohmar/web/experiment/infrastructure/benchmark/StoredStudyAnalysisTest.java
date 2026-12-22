package org.kohmar.web.experiment.infrastructure.benchmark;

import java.util.Set;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.kohmar.web.experiment.infrastructure.benchmark.StoredStudyAnalysis.pairKey;

class StoredStudyAnalysisTest {
    private final ObjectMapper json = new ObjectMapper();

    private JsonNode parameters(String profile, int size, int rate, int devices) {
        var result = json.createObjectNode();
        result.putArray("variants").addObject().put("adapter", "T01").put("codec", "json").put("profile", profile);
        var load = result.putObject("workload").put("rate_basis", "total");
        load.putArray("payload_bytes").add(size);
        load.putArray("rate_per_second").add(rate);
        load.putArray("devices").add(devices);
        return result;
    }

    @Test
    void identicalInputsAndSchedulesCanStillHaveDistinctTransportProfiles() {
        var stock = parameters("poll-v1", 256, 10, 1);
        var controlled = parameters("controlled", 256, 10, 1);
        assertThat(pairKey(0, "inputs", "schedule", stock, Set.of()))
                .isEqualTo(pairKey(0, "inputs", "schedule", stock.deepCopy(), Set.of()))
                .isNotEqualTo(pairKey(0, "inputs", "schedule", controlled, Set.of()));
    }

    @Test
    void changingRatePreservesPairsByPayloadSizeAndSourceCount() {
        var allowed = Set.of("/workload/rate_per_second/", "/inputs_sha256", "/schedule_sha256");
        var control = pairKey(0, "inputA", "scheduleA", parameters("controlled", 256, 10, 1), allowed);
        assertThat(control).isEqualTo(pairKey(0, "inputB", "scheduleB", parameters("controlled", 256, 20, 1), allowed))
                .isNotEqualTo(pairKey(0, "inputB", "scheduleB", parameters("controlled", 512, 20, 1), allowed))
                .isNotEqualTo(pairKey(0, "inputB", "scheduleB", parameters("controlled", 256, 20, 10), allowed))
                .isNotEqualTo(pairKey(1, "inputB", "scheduleB", parameters("controlled", 256, 20, 1), allowed));
    }
}
