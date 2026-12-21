package org.kohmar.web.experiment.application;

import java.io.IOException;
import java.nio.file.Path;
import java.util.function.BiConsumer;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import org.kohmar.web.experiment.domain.CodecFormat;
import org.kohmar.web.experiment.domain.Transport;
import org.kohmar.web.experiment.domain.Study.Level;
import org.kohmar.web.experiment.domain.Study.Preview;
import org.kohmar.web.experiment.domain.Study.Phase;
import org.kohmar.web.experiment.domain.Study.Work;

public interface StudyStand {
    boolean available();
    boolean available(CodecFormat format);
    default boolean available(Transport transport, boolean nodes) {
        return !nodes && transport == Transport.HTTPS_JSON && available();
    }

    default boolean available(Preview preview) {
        if (preview.level() != Level.CODEC) return available();
        return preview.matrix().variants().stream().map(variant -> CodecFormat.require(variant.transport()))
                .distinct().allMatch(this::available);
    }

    void execute(Work work, Path directory, BooleanSupplier cancel, Consumer<Phase> progress,
                 BiConsumer<Long, Long> counts)
            throws IOException, InterruptedException;

    default void recover(Work work, Path directory) throws IOException {}
}
