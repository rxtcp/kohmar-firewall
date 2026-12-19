package org.kohmar.web.experiment.infrastructure.filesystem;

import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import org.kohmar.web.shared.domain.Rejection;

public final class ExperimentPaths {
    private ExperimentPaths() {}

    public static Path within(Path root, String relative) {
        try {
            if (relative.isBlank() || relative.length() > 512 || relative.contains("\\")
                    || relative.codePoints().anyMatch(Character::isISOControl)) throw invalid();
            Path name = Path.of(relative);
            if (name.isAbsolute()) throw invalid();
            Path current = root;
            for (Path part : name) {
                if (part.toString().equals(".") || part.toString().equals("..")) throw invalid();
                current = current.resolve(part);
                if (Files.isSymbolicLink(current)) throw invalid();
            }
            return current;
        } catch (InvalidPathException invalid) {
            throw invalid();
        }
    }

    private static Rejection invalid() {
        return new Rejection(Rejection.Reason.INVALID, "Artifact path must stay within the job");
    }
}
