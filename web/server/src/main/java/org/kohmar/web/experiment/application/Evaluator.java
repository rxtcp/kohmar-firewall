package org.kohmar.web.experiment.application;

import java.io.IOException;
import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicBoolean;
import org.kohmar.web.experiment.domain.ExperimentOptions;

public interface Evaluator {
    String run(Path root, ExperimentOptions options, AtomicBoolean cancelled) throws IOException, InterruptedException;
}
