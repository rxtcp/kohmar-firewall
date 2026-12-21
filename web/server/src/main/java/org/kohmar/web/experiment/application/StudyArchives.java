package org.kohmar.web.experiment.application;

import java.io.InputStream;
import java.nio.file.Path;
import org.kohmar.web.experiment.domain.JobKey;
import org.kohmar.web.experiment.domain.Study.ArchiveId;

public interface StudyArchives {
    record Download(Path path, long size, String sha256) {}

    Download export(JobKey study);
    String importArchive(String owner, InputStream archive);
    String summary(String owner, ArchiveId archive);
    String request(String owner, ArchiveId archive);
    Download file(String owner, ArchiveId archive, String name);
}
