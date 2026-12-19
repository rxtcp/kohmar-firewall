package org.kohmar.web.experiment.domain;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.kohmar.web.shared.domain.Rejection;

// Keep additional CLI metadata when resuming an existing run.
public record ExperimentOptions(Map<String, Object> values) {
    private static final Set<String> MODES = Set.of("import", "score", "benchmark", "dataset");

    public ExperimentOptions {
        values = Collections.unmodifiableMap(new LinkedHashMap<>(values));
    }

    public void validate() {
        if (!MODES.contains(mode())) throw new Rejection(Rejection.Reason.INVALID, "Invalid experiment mode");
    }

    public String mode() {
        return text("mode", "");
    }

    public boolean importing() {
        return mode().equals("import");
    }

    public String input() {
        return text("input", "");
    }

    public String capture() {
        return text("capture", "capture");
    }

    public Optional<String> profile() {
        return Optional.ofNullable(values.get("profile")).map(Object::toString);
    }

    public String dataset() {
        return text("dataset", "");
    }

    public String split() {
        return text("split", "test");
    }

    public boolean allowPartial() {
        return Boolean.parseBoolean(text("allow_partial", "false"));
    }

    public int repeats() {
        if (values.get("repeat") instanceof Number count) return count.intValue();
        try {
            return Integer.parseInt(text("repeat", "5"));
        } catch (NumberFormatException invalid) {
            return 5;
        }
    }

    public String conditions() {
        var conditions = text("conditions", "");
        return conditions.substring(0, Math.min(256, conditions.length()));
    }

    private String text(String name, String fallback) {
        return Optional.ofNullable(values.get(name)).map(Object::toString).orElse(fallback);
    }
}
