package org.kohmar.web.experiment.infrastructure.benchmark;

import java.util.Comparator;
import java.util.HashMap;
import java.util.Map;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

final class ScenarioPolicy {
    private record Rule(int id, int priority, boolean enabled) {}

    private final Map<Integer, Rule> rules = new HashMap<>();
    private long version;

    ObjectNode execute(JsonNode body, Inputs.Sample sample) {
        var json = JsonNodeFactory.instance;
        var cells = json.arrayNode();
        int id = body.path("rule_id").asInt();
        int priority = body.path("priority").asInt();
        boolean current = Long.parseUnsignedLong(body.path("expected_version").asText()) == version;
        if (current) {
            switch (body.path("policy_action").asText()) {
                case "create", "edit" -> {
                    rules.put(id, new Rule(id, priority, body.path("policy_action").asText().equals("create")));
                    version++;
                }
                case "reorder" -> {
                    var old = java.util.Objects.requireNonNull(rules.get(id));
                    rules.put(id, new Rule(id, priority, old.enabled()));
                    version++;
                }
                case "delete" -> {
                    rules.remove(id);
                    version++;
                }
                case "model_snapshot" -> {
                    for (int cell = 0; cell < 4; cell++) cells.add(cell(sample, cell));
                }
                case "model_cell" -> cells.add(cell(sample, id));
                default -> throw new IllegalArgumentException("policy_action");
            }
        }
        var result = json.objectNode().put("status", current ? "applied" : "rejected")
                .put("state_version", Long.toUnsignedString(version));
        var snapshot = result.putArray("rules");
        rules.values().stream().sorted(Comparator.comparingInt(Rule::priority).thenComparingInt(Rule::id))
                .forEach(rule -> snapshot.addObject().put("rule_id", rule.id()).put("priority", rule.priority())
                        .put("enabled", rule.enabled()));
        result.set("cells", cells);
        return result;
    }

    private static ObjectNode cell(Inputs.Sample sample, int id) {
        var result = JsonNodeFactory.instance.objectNode().put("row", id / 2).put("column", id % 2);
        var weights = result.putArray("weights_milli");
        long value = Inputs.word(sample.seed(), sample.repeat(), id);
        for (int bit = 0; bit < 8; bit++) weights.add((int) ((value >>> (8 * bit)) & 255) - 128);
        return result;
    }
}
