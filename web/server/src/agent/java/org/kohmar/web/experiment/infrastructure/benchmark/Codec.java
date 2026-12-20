package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.IOException;
import tools.jackson.databind.node.ObjectNode;

public interface Codec {
    final class RejectedInput extends IllegalArgumentException {
        RejectedInput(String reason) {
            super(reason);
        }
    }

    record Frame(byte[] data, int length) {
        long token() {
            return length + (data[0] & 255) + (data[length / 2] & 255) + (data[length - 1] & 255);
        }
    }

    String id();
    void prepare(ObjectNode value) throws IOException;
    Frame encode(boolean reuse) throws IOException;
    int materialize(byte[] frame) throws IOException;
    byte[] logical(byte[] frame) throws IOException;
}
