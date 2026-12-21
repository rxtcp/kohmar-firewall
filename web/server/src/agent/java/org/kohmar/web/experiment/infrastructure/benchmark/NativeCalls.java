package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.Path;
import java.util.ServiceLoader;
import org.kohmar.agent.NativeJni;

interface NativeCalls extends AutoCloseable {
    int abi() throws IOException;
    int empty(int version) throws IOException;
    int array(int version, byte[] input, int offset, int width, ByteBuffer output, int outputOffset) throws IOException;
    int buffer(int version, ByteBuffer input, int offset, int width, int elements, ByteBuffer output,
               int outputOffset) throws IOException;
    void crashFixture() throws IOException;
    @Override void close();

    static NativeCalls open(String adapter, Path library) throws IOException {
        return switch (adapter) {
            case "T08" -> new JniCalls(library);
            case "T09" -> new ForeignCalls(library);
            case "T11" -> ServiceLoader.load(JnaProvider.class).findFirst()
                    .orElseThrow(() -> new IOException("jna_unavailable")).open(library);
            default -> throw new IOException("native_adapter");
        };
    }

    interface JnaProvider {
        NativeCalls open(Path library) throws IOException;
    }

    static boolean inputBounds(int offset, int width, int elements, int capacity) {
        return offset >= 0 && width >= 0 && width <= 65536 && elements >= 1 && elements <= 64
                && offset <= capacity - width * elements;
    }

    static boolean outputBounds(ByteBuffer output, int offset, int elements) {
        return output.isDirect() && !output.isReadOnly() && offset >= 0 && offset <= output.capacity() - Long.BYTES * elements;
    }

    final class JniCalls implements NativeCalls {
        JniCalls(Path library) { NativeJni.load(library); }

        @Override public int abi() { return NativeJni.abi(); }
        @Override public int empty(int version) { return NativeJni.empty(version); }

        @Override public int array(int version, byte[] input, int offset, int width, ByteBuffer output, int outputOffset) {
            if (output.isReadOnly()) return 3;
            return NativeJni.array(version, input, offset, width, output, outputOffset);
        }

        @Override public int buffer(int version, ByteBuffer input, int offset, int width, int elements,
                                    ByteBuffer output, int outputOffset) {
            if (output.isReadOnly()) return 3;
            return NativeJni.buffer(version, input, offset, width, elements, output, outputOffset);
        }

        @Override public void crashFixture() { NativeJni.crashFixture(); }
        @Override public void close() {
            // The JVM owns the loaded JNI library.
        }
    }
}
