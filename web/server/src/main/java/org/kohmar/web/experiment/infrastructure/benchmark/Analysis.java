package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.jspecify.annotations.Nullable;
import org.kohmar.web.experiment.domain.measurement.Measurements;
import org.kohmar.web.experiment.infrastructure.filesystem.ObservationLog;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.module.SimpleModule;
import tools.jackson.databind.ser.std.ToStringSerializer;

public final class Analysis {
    private static final JsonMapper JSON = JsonMapper.builder().addModule(new SimpleModule()
            .addSerializer(Long.class, ToStringSerializer.instance)
            .addSerializer(long.class, ToStringSerializer.instance)).build();

    private Analysis() {}

    public static byte[] encode(Object result) {
        return JSON.writeValueAsBytes(result);
    }

    private static @Nullable Long number(JsonNode row, String name) {
        return row.has(name) ? Long.valueOf(row.path(name).asText()) : null;
    }

    private static Measurements.Entry decode(JsonNode row) {
        var id = new Measurements.Id(row.path("source_id").asText(), row.path("stream_id").asText(),
                row.path("sequence").asText(), row.path("direction").asText());
        return new Measurements.Entry(id, row.path("correlation_id").asText(), row.path("operation").asText(),
                row.path("clock_id").asText(), row.path("role").asText().equals("sender"), row.path("send_index").asInt(),
                row.path("outcome").asText(), row.path("ack_level").asText(), row.path("content_verified").asBoolean(),
                row.path("out_of_order").asBoolean(), number(row, "scheduled_ns"), number(row, "submitted_ns"),
                number(row, "received_ns"), number(row, "handled_ns"), number(row, "ack_received_ns"),
                number(row, "deadline_ns"), row.path("payload_bytes").asInt(), number(row, "encoded_bytes"),
                number(row, "framed_bytes"), row.has("batch_id") ? row.path("batch_id").asText() : null);
    }

    public static Measurements.Report read(Contract contract, Path file, long planned, long duration,
                                           long drain, boolean receiver, long missing) throws IOException {
        return read(contract, List.of(file), new Measurements(planned, duration, drain, receiver, Set.of()), missing);
    }

    public static Measurements.Report readJournal(Contract contract, Path directory,
                                                  List<ObservationLog.Block> index, Measurements metrics,
                                                  long missing) throws IOException {
        var complete = new ArrayList<Path>();
        int position = 0;
        for (var block : index) {
            if (!block.name().equals("block-" + position++ + ".jsonl"))
                throw new IllegalArgumentException("block_order");
            if (block.intact(directory)) complete.add(directory.resolve(block.name()));
            else missing = Math.addExact(missing, block.rows());
        }
        return read(contract, complete, metrics, missing);
    }

    public static Measurements.Report read(Contract contract, List<Path> blocks, Measurements metrics, long missing)
            throws IOException {
        List<String> scope = null;
        for (Path file : blocks) {
            try (var reader = Files.newBufferedReader(file)) {
                for (String line; (line = reader.readLine()) != null;) {
                    var row = contract.read("observation", line.getBytes(StandardCharsets.UTF_8));
                    var attempt = List.of(row.path("study_id").asText(), row.path("variant_id").asText(),
                            row.path("run_id").asText(), row.path("attempt_id").asText());
                    if (scope == null) scope = attempt;
                    else if (!scope.equals(attempt)) throw new IllegalArgumentException("mixed_attempts");
                    if (row.path("phase").asText().equals("measure")) metrics.add(decode(row));
                }
            }
        }
        return metrics.finish(missing);
    }
}
