package org.kohmar.web.experiment.infrastructure.benchmark;

import static org.kohmar.web.experiment.infrastructure.benchmark.NativeCalls.inputBounds;
import static org.kohmar.web.experiment.infrastructure.benchmark.NativeCalls.outputBounds;

import com.sun.jna.Function;
import com.sun.jna.Library;
import com.sun.jna.Memory;
import com.sun.jna.Native;
import com.sun.jna.NativeLibrary;
import com.sun.jna.Pointer;
import java.io.IOException;
import java.lang.foreign.ValueLayout;
import java.lang.ref.Reference;
import java.net.URISyntaxException;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.Objects;

public final class JnaBinding implements NativeCalls.JnaProvider {
    @Override public NativeCalls open(Path path) throws IOException {
        // The separate JVM uses the dispatch library shipped in the pinned JAR.
        System.clearProperty("jna.boot.library.path");
        System.setProperty("jna.nosys", "true");
        try {
            var archive = Path.of(Native.class.getProtectionDomain().getCodeSource().getLocation().toURI());
            var bundled = archive.resolveSibling("native");
            if (Files.isRegularFile(bundled.resolve("libjnidispatch.so")))
                System.setProperty("jna.boot.library.path", bundled.toString());
        } catch (URISyntaxException invalid) {
            throw new IOException("jna_location", invalid);
        }
        if (Native.getNativeSize(Integer.TYPE) != Integer.BYTES || Native.POINTER_SIZE != ValueLayout.ADDRESS.byteSize())
            throw new IOException("native_layout");
        var library = NativeLibrary.getInstance(path.toAbsolutePath().normalize().toString(),
                Map.of(Library.OPTION_CALLING_CONVENTION, Function.C_CONVENTION));
        try {
            return new Calls(library);
        } catch (RuntimeException | LinkageError failure) {
            library.close();
            throw new IOException("native_symbols", failure);
        }
    }

    private static final class Calls implements NativeCalls {
        private final NativeLibrary library;
        private final Function abi;
        private final Function empty;
        private final Function sum;
        private boolean closed;

        Calls(NativeLibrary library) {
            this.library = library;
            abi = library.getFunction("kohmar_call_abi");
            empty = library.getFunction("kohmar_call_empty");
            sum = library.getFunction("kohmar_call_sum");
        }

        private void requireOpen() throws IOException {
            if (closed) throw new IOException("native_closed");
        }

        @Override public int abi() throws IOException {
            requireOpen();
            return abi.invokeInt(new Object[0]);
        }

        @Override public int empty(int version) throws IOException {
            requireOpen();
            return empty.invokeInt(new Object[]{version});
        }

        private static Pointer address(ByteBuffer buffer, int offset) {
            return Objects.requireNonNull(Native.getDirectBufferPointer(buffer.duplicate().clear())).share(offset);
        }

        @Override public int array(int version, byte[] input, int offset, int width, ByteBuffer output,
                                   int outputOffset) throws IOException {
            requireOpen();
            if (version != 1) return 1;
            if (!inputBounds(offset, width, 1, input.length)) return 2;
            if (!outputBounds(output, outputOffset, 1)) return 3;
            try (var copy = new Memory(Math.max(width, 1))) {
                copy.write(0, input, offset, width);
                return sum.invokeInt(new Object[]{version, copy, width, 1, address(output, outputOffset), output.capacity() - outputOffset});
            } finally {
                Reference.reachabilityFence(output);
            }
        }

        @Override public int buffer(int version, ByteBuffer input, int offset, int width, int elements,
                                    ByteBuffer output, int outputOffset) throws IOException {
            requireOpen();
            if (version != 1) return 1;
            if (!input.isDirect() || !inputBounds(offset, width, elements, input.capacity())) return 2;
            if (!outputBounds(output, outputOffset, elements)) return 3;
            try {
                return sum.invokeInt(new Object[]{version, address(input, offset), width, elements,
                        address(output, outputOffset), output.capacity() - outputOffset});
            } finally {
                Reference.reachabilityFence(input);
                Reference.reachabilityFence(output);
            }
        }

        @Override public void crashFixture() throws IOException {
            requireOpen();
            library.getFunction("kohmar_call_crash_fixture").invokeVoid(new Object[0]);
        }

        @Override public void close() {
            if (closed) return;
            closed = true;
            library.close();
        }
    }
}
