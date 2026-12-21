package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.IOException;
import java.util.Arrays;
import tools.jackson.databind.node.ObjectNode;

public interface Codec {
    final class RejectedInput extends IllegalArgumentException {
        RejectedInput(String reason) {
            super(reason);
        }
    }

    record Frame(byte[] data, int offset, int length) {
        Frame(byte[] data, int length) { this(data, 0, length); }

        byte[] copy() { return Arrays.copyOfRange(data, offset, offset + length); }

        long token() {
            return length + (data[offset] & 255) + (data[offset + length / 2] & 255) + (data[offset + length - 1] & 255);
        }
    }

    String id();
    void prepare(ObjectNode value) throws IOException;
    Frame encode(boolean reuse) throws IOException;
    int materialize(byte[] frame) throws IOException;
    byte[] logical(byte[] frame) throws IOException;
    default boolean supportsInspection() { return false; }
    default void validate(byte[] frame) { throw new UnsupportedOperationException("validate"); }
    default long readFields(byte[] frame) { throw new UnsupportedOperationException("read_fields"); }
}
