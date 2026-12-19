package org.kohmar.web;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Path;
import java.util.List;
import java.util.spi.ToolProvider;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class ArchitectureTests {
    private static final String ROOT = "org.kohmar.web.";
    private static final List<String> CONTEXTS = List.of("device", "experiment", "shared");

    @Test
    void dependenciesPointInwardsForEveryClassIncludingNestedClasses() throws Exception {
        var tool = ToolProvider.findFirst("jdeps").orElseThrow();
        var output = new StringWriter();
        var classes = Path.of(KohmarWeb.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        try (var writer = new PrintWriter(output)) {
            assertThat(tool.run(writer, writer, "-verbose:class", "-filter:none", classes.toString()))
                    .withFailMessage(output.toString()).isZero();
        }
        var dependencies = output.toString().lines().map(String::strip).map(line -> line.split("\\s+"))
                .filter(parts -> parts.length >= 3 && parts[0].startsWith(ROOT) && parts[1].equals("->"))
                .toList();
        assertThat(dependencies).isNotEmpty();
        assertThat(dependencies.stream().filter(parts -> !permitted(parts[0], parts[2]))
                .map(parts -> parts[0] + " -> " + parts[2]).distinct().toList()).isEmpty();
        for (String context : List.of("device", "experiment")) {
            for (String layer : List.of("domain", "application", "adapter.web", "infrastructure.persistence")) {
                assertThat(dependencies.stream().anyMatch(parts -> parts[0].startsWith(ROOT + context + "." + layer + ".")))
                        .as("%s.%s", context, layer).isTrue();
            }
        }
    }

    @Test
    void experimentSubmissionTakesDomainOptionsAndApplicationUploads() throws Exception {
        var operations = Class.forName(ROOT + "experiment.application.ExperimentOperations");
        var submit = java.util.Arrays.stream(operations.getMethods())
                .filter(method -> method.getName().equals("submit")).findFirst().orElseThrow();
        assertThat(submit.getParameterTypes()[1].getPackageName()).isEqualTo(ROOT + "experiment.domain");
        assertThat(submit.getGenericParameterTypes()[2].getTypeName())
                .contains(ROOT + "experiment.application.ExperimentOperations$Upload");
    }

    private static boolean permitted(String source, String target) {
        if (source.equals(ROOT + "package-info")) return target.equals("java.lang.Object") || target.equals("org.jspecify.annotations.NullMarked");
        if (source.startsWith(ROOT + "bootstrap.") || source.startsWith(ROOT + "KohmarWeb"))
            return !target.startsWith(ROOT) || !target.contains(".infrastructure.persistence.");
        String context = source.substring(ROOT.length()).split("\\.")[0];
        if (!CONTEXTS.contains(context)) return false;
        String own = ROOT + context + ".";
        boolean domain = source.startsWith(own + "domain.");
        boolean application = source.startsWith(own + "application.");
        boolean http = source.startsWith(own + "adapter.web.");
        boolean infrastructure = source.startsWith(own + "infrastructure.");
        if (!domain && !application && !http && !infrastructure) return false;
        if (target.startsWith("java.") || target.startsWith("org.jspecify.") ||
                target.startsWith(own + "domain.") || target.startsWith(ROOT + "shared.domain.")) return true;
        if (domain) return false;
        if (target.startsWith(own + "application.") || target.startsWith(ROOT + "shared.application.")) return true;
        if (target.startsWith(ROOT)) {
            return http && (target.startsWith(own + "adapter.web.") || target.startsWith(ROOT + "shared.adapter.web."))
                    || infrastructure && (target.startsWith(own + "infrastructure.")
                    || target.startsWith(ROOT + "shared.infrastructure."));
        }
        if (application) return target.startsWith("org.springframework.stereotype.")
                || target.startsWith("org.springframework.transaction.annotation.")
                || target.startsWith("org.springframework.scheduling.annotation.")
                || target.startsWith("org.springframework.context.annotation.") || target.startsWith("jakarta.annotation.")
                || target.startsWith("org.slf4j.");
        if (target.startsWith("org.springframework.data.") || target.startsWith("org.springframework.jdbc."))
            return source.startsWith(own + "infrastructure.persistence.");
        return http || !target.startsWith("org.springframework.web.") && !target.startsWith("org.springframework.http.");
    }
}
