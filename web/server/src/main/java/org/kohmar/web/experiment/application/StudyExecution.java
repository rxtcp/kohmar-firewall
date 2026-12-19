package org.kohmar.web.experiment.application;

import java.io.IOException;

public interface StudyExecution {
    void reconcile() throws IOException;
    void step() throws IOException, InterruptedException;
    void stop();
}
