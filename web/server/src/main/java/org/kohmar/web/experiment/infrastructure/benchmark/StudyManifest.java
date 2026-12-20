package org.kohmar.web.experiment.infrastructure.benchmark;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.UUID;
import org.jspecify.annotations.Nullable;
import org.kohmar.web.experiment.domain.ExperimentId;
import org.kohmar.web.experiment.domain.Study.AttemptId;
import org.kohmar.web.experiment.domain.Study.Origin;
import org.kohmar.web.experiment.domain.Study.Plan;
import org.kohmar.web.experiment.domain.Study.Preview;
import org.kohmar.web.experiment.domain.Study.Run;
import org.kohmar.web.experiment.domain.Study.RunId;
import org.kohmar.web.experiment.domain.Study.Unit;
import org.kohmar.web.experiment.domain.StudyMatrix.Variant;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

final class StudyManifest {
    private StudyManifest() {}

    private static void identify(ObjectNode manifest, ExperimentId id, @Nullable Origin origin) {
        manifest.put("study_id", id.toString()).put("relation", origin == null ? "root" : origin.relation());
        if (origin != null) manifest.put("parent_study_id", origin.parent().toString());
    }

    static Plan freeze(ObjectMapper json, ExperimentId id, Preview preview, @Nullable Origin origin) {
        var manifest = json.createObjectNode().put("schema_version", 1).put("plan_sha256", preview.hash());
        manifest.put("fingerprint", preview.fingerprint());
        identify(manifest, id, origin);
        manifest.set("request", json.readTree(preview.request()));
        manifest.set("plan", json.readTree(preview.normalized()));
        var units = new ArrayList<Unit>();
        var documents = new HashMap<Variant, ObjectNode>();
        for (int i = 0; i < preview.units().size(); i++) {
            var template = preview.units().get(i);
            var document = (ObjectNode) json.readTree(template.manifest());
            identify(document, id, origin);
            documents.put(preview.matrix().variants().get(i), document);
            units.add(new Unit(template.variant(), document.toString(), template.settings()));
        }
        var runs = new ArrayList<Run>();
        var sequence = manifest.putArray("runs");
        for (var trial : preview.matrix().order()) {
            var document = java.util.Objects.requireNonNull(documents.get(trial.variant()));
            var item = document.path("runs").path(trial.repeat());
            sequence.add(item);
            runs.add(new Run(new RunId(UUID.fromString(item.path("run_id").asText())),
                    new AttemptId(UUID.fromString(item.path("attempt_id").asText())),
                    item.path("variant_id").asText(), trial.repeat()));
        }
        return new Plan(manifest.toString(), List.copyOf(units), List.copyOf(runs), preview.proof());
    }
}
