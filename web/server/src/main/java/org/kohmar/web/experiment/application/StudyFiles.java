package org.kohmar.web.experiment.application;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import org.jspecify.annotations.Nullable;
import org.kohmar.web.experiment.domain.Study.Artifact;
import org.kohmar.web.experiment.domain.Study.AttemptId;
import org.kohmar.web.experiment.domain.Study.Work;

public interface StudyFiles {
    record Outcome(String reason, @Nullable String summary, List<Artifact> files) {}
    Path staging() throws IOException;
    boolean busy(AttemptId attempt);
    Outcome inspect(Work work) throws IOException;
    void publish(AttemptId attempt, List<Artifact> indexed) throws IOException;
    byte[] read(Artifact file) throws IOException;
    void transfer(Artifact file, OutputStream target) throws IOException;
    Optional<String> damage(Artifact file);
    void delete(List<AttemptId> attempts) throws IOException;
}
