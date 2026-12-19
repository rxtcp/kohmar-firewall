package org.kohmar.web.experiment.application;

import java.io.IOException;
import java.nio.file.Path;
import java.util.function.BiConsumer;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import org.kohmar.web.experiment.domain.Study.Phase;
import org.kohmar.web.experiment.domain.Study.Work;

public interface StudyStand {
    boolean available();
    void execute(Work work, Path directory, BooleanSupplier cancel, Consumer<Phase> progress,
                 BiConsumer<Long, Long> counts)
            throws IOException, InterruptedException;
}
