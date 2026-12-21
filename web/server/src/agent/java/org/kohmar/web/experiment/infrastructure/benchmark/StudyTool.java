package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.kohmar.web.experiment.domain.measurement.Measurements;
import org.kohmar.web.experiment.infrastructure.filesystem.ObservationLog;
import tools.jackson.databind.ObjectMapper;

public final class StudyTool {
    private static final ObjectMapper JSON = new ObjectMapper();

    private StudyTool() {}

    public static void main(String[] args) throws IOException {
        var contract = new Contract(Files.readAllBytes(Path.of("schema.json")));
        if (args.length == 1 && args[0].equals("prepare")) {
            var request = contract.read("request", Files.readAllBytes(Path.of("request.json")));
            var profile = contract.read("profile", Files.readAllBytes(Path.of("profile.json")));
            Files.write(Path.of("manifest.json"), Contract.canonical(contract.create(request, profile)));
        } else if (args.length == 1 && args[0].equals("analyze")) {
            var plan = JSON.readTree(Path.of("plan.json"));
            var manifest = contract.read("manifest", Contract.canonical(plan.path("manifest")));
            var timing = manifest.path("request").path("timing");
            boolean sharedSenderBatches = manifest.path("request").path("scenario").path("id").asText().equals("S09");
            long count = Long.parseLong(manifest.path("runs").path(plan.path("repeat").asInt()).path("count").asText());
            var metrics = new Measurements(count, timing.path("measure_s").asLong() * 1000000000L,
                    timing.path("drain_s").asLong() * 1000000000L, true, Set.of(), Measurements.Ack.HANDLER, sharedSenderBatches);
            long missing = 0;
            var files = new ArrayList<Path>();
            for (var role : List.of("cpp", "java")) {
                var root = Path.of(role);
                var index = JSON.readTree(root.resolve("index.json"));
                missing += Long.parseLong(index.path("missing").asText());
                int position = 0;
                for (var node : index.path("blocks")) {
                    var block = JSON.treeToValue(node, ObservationLog.Block.class);
                    if (!block.name().equals("block-" + position++ + ".jsonl") || !block.intact(root))
                        throw new IOException("incomplete_journal");
                    files.add(root.resolve(block.name()));
                }
            }
            Files.write(Path.of("report.json"), Analysis.encode(Analysis.read(contract, files, metrics, missing)));
        } else {
            throw new IllegalArgumentException("operation");
        }
    }
}
