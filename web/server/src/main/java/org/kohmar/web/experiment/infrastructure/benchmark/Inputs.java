package org.kohmar.web.experiment.infrastructure.benchmark;

import java.util.HexFormat;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

final class Inputs {
    private static final JsonNodeFactory JSON = JsonNodeFactory.instance;

    private Inputs() {}

    static int offeredRate(JsonNode load) {
        int nominal = load.path("rate_per_second").path(0).asInt();
        return load.path("rate_basis").asText().equals("per_device") ? nominal * load.path("devices").path(0).asInt() : nominal;
    }

    static long word(long seed, int repeat, long index) {
        long z = seed + (index + 1 + ((long) repeat << 48)) * 0x9e3779b97f4a7c15L;
        z = (z ^ (z >>> 30)) * 0xbf58476d1ce4e5b9L;
        z = (z ^ (z >>> 27)) * 0x94d049bb133111ebL;
        return z ^ (z >>> 31);
    }

    static ObjectNode message(long seed, int repeat, int index, String corpus, int size) {
        return message(seed, repeat, index, corpus, size, "", 1);
    }

    private static ObjectNode message(long seed, int repeat, int index, String corpus, int size, String scenario, int devices) {
        if (index < 0 || repeat < 0 || repeat > 9999 || size < 0 || size > 65536 || devices < 1)
            throw new IllegalArgumentException("Invalid input dimensions");
        long number = word(seed, repeat, index);
        String source = Integer.toString(index % devices + 1);
        String sequence = Integer.toString(index / devices + 1);
        String key = source + "-" + sequence;
        var body = JSON.objectNode();
        switch (corpus) {
            case "empty" -> {
                if (size != 0) throw new IllegalArgumentException("Expected empty payload");
            }
            case "bytes" -> {
                byte[] data = new byte[size];
                for (int i = 0; i < size; i++) data[i] = (byte) (number + i);
                body.put("hex", HexFormat.of().formatHex(data));
            }
            case "snapshot" -> body.put("packets", Long.toUnsignedString(number))
                    .put("capture_active", true).put("cpu_milli_pct", 0);
            case "alert" -> body.put("alert_id", Long.toUnsignedString(number)).put("detector", "pst")
                    .put("score_milli", (int) Long.remainderUnsigned(number, 100001))
                    .put("label", "Тревога").put("rule_id", -1);
            case "command" -> body.put("command_id", key).put("type", "policy_sync");
            case "command_result" -> body.put("command_id", key).put("status", "applied");
            case "policy" -> body.put("version", Long.toUnsignedString(number))
                    .put("rule_id", 1).put("priority", 0).put("enabled", false);
            case "som" -> {
                var weights = body.put("row", 0).put("column", 1).putArray("weights_milli");
                for (int i = 0; i < 8; i++) weights.add((int) ((number >>> (8 * i)) & 255) - 128);
            }
            default -> throw new IllegalArgumentException("Unknown corpus");
        }
        if (scenario.equals("S05") && corpus.equals("command")) {
            int step = index % 8;
            int cycle = index / 8;
            String[] actions = {"create", "create", "edit", "reorder", "edit", "delete", "model_snapshot", "model_cell"};
            int[] versions = {0, 1, 2, 3, 0, 4, 5, 5};
            int[] priorities = {100, 200, 150, 50, 300, 0, 0, 0};
            body.put("policy_action", actions[step]).put("expected_version", Integer.toString(cycle * 5 + versions[step]))
                    .put("rule_id", step >= 6 ? step - 6 : cycle * 2 + (step == 1 || step == 3 ? 2 : 1))
                    .put("priority", priorities[step]);
        }
        if (!corpus.equals("empty") && !corpus.equals("bytes")) {
            int padding = size - Contract.canonical(body.put("pad", "")).length;
            if (padding < 0) throw new IllegalArgumentException("Payload too small");
            body.put("pad", "x".repeat(padding));
        }
        var result = JSON.objectNode().put("schema_version", 1).put("corpus", corpus)
                .put("source_id", source).put("stream_id", "main").put("sequence", sequence)
                .put("correlation_id", key).put("payload_bytes", size).put("actual_bytes", size);
        result.set("body", body);
        return result.put("content_sha256", Contract.digest(result));
    }

    record Sample(long seed, int repeat, String corpus, int size, int count, int rate, String scenario, int devices) {
        Sample(long seed, int repeat, String corpus, int size, int count, int rate) {
            this(seed, repeat, corpus, size, count, rate, "", 1);
        }

        ObjectNode at(int index) {
            boolean alert = scenario.equals("S02") && index % 20 == 0 || scenario.equals("S06") && index % 4 != 0;
            return message(seed, repeat, index, alert ? "alert" : corpus, size, scenario, devices);
        }

        String inputsHash() {
            var hash = Contract.sha256();
            for (int i = 0; i < count; i++) {
                hash.update(Contract.canonical(at(i)));
                hash.update((byte) '\n');
            }
            return HexFormat.of().formatHex(hash.digest());
        }

        String scheduleHash() {
            var times = JSON.arrayNode();
            for (int i = 0; i < count; i++) times.add(Long.toString(scheduledNs(i)));
            return Contract.digest(times);
        }

        long scheduledNs(int index) {
            if (scenario.equals("S04")) {
                long start = index * 1_000_000_000L / rate;
                long end = (index + 1L) * 1_000_000_000L / rate;
                return start + Long.remainderUnsigned(word(seed, repeat, index), end - start);
            }
            if (!scenario.equals("S03") && !scenario.equals("S06")) return index * 1_000_000_000L / rate;
            int baseline = Math.min(index, count / 4);
            int burst = Math.min(index - baseline, count / 2);
            int recovery = index - baseline - burst;
            return (4L * baseline + burst + 2L * recovery) * 1_000_000_000L / (2 * rate);
        }
    }

}
