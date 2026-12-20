package org.kohmar.web.experiment.infrastructure.benchmark;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.nio.ByteBuffer;
import java.nio.file.Path;

final class ForeignCalls implements NativeCalls {
    private final Arena libraryArena = Arena.ofShared();
    private final SymbolLookup symbols;
    private final MethodHandle abi;
    private final MethodHandle empty;
    private final MethodHandle sum;

    ForeignCalls(Path library) throws IOException {
        try {
            symbols = SymbolLookup.libraryLookup(library.toAbsolutePath().normalize(), libraryArena);
            abi = link("abi", FunctionDescriptor.of(JAVA_INT));
            empty = link("empty", FunctionDescriptor.of(JAVA_INT, JAVA_INT));
            sum = link("sum", FunctionDescriptor.of(JAVA_INT, JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS, JAVA_INT));
        } catch (RuntimeException failure) {
            libraryArena.close();
            throw new IOException("native_symbols", failure);
        }
    }

    private MethodHandle link(String symbol, FunctionDescriptor descriptor) {
        return Linker.nativeLinker().downcallHandle(symbols.find("kohmar_call_" + symbol).orElseThrow(), descriptor);
    }

    private static IOException failure(Throwable cause) {
        if (cause instanceof Error error) throw error;
        return new IOException("native_call", cause);
    }

    @Override public int abi() throws IOException {
        try {
            return (int) abi.invokeExact();
        } catch (Throwable problem) {
            throw failure(problem);
        }
    }

    @Override public int empty(int version) throws IOException {
        try {
            return (int) empty.invokeExact(version);
        } catch (Throwable problem) {
            throw failure(problem);
        }
    }

    private static boolean inputBounds(int offset, int width, int elements, int capacity) {
        return offset >= 0 && width >= 0 && width <= 65536 && elements >= 1 && elements <= 64
                && offset <= capacity - width * elements;
    }

    private static boolean outputBounds(ByteBuffer output, int offset, int elements) {
        return output.isDirect() && !output.isReadOnly() && offset >= 0 && offset <= output.capacity() - 8 * elements;
    }

    private static MemorySegment segment(ByteBuffer buffer, int offset) {
        return MemorySegment.ofBuffer(buffer.duplicate().clear()).asSlice(offset);
    }

    @Override public int array(int version, byte[] input, int offset, int width, ByteBuffer output,
                               int outputOffset) throws IOException {
        if (version != 1) return 1;
        if (!inputBounds(offset, width, 1, input.length)) return 2;
        if (!outputBounds(output, outputOffset, 1)) return 3;
        try (var arena = Arena.ofConfined()) {
            var copy = arena.allocate(Math.max(1, width));
            MemorySegment.copy(MemorySegment.ofArray(input), offset, copy, 0, width);
            return (int) sum.invokeExact(version, copy, width, 1, segment(output, outputOffset), output.capacity() - outputOffset);
        } catch (Throwable problem) {
            throw failure(problem);
        }
    }

    @Override public int buffer(int version, ByteBuffer input, int offset, int width, int elements,
                                ByteBuffer output, int outputOffset) throws IOException {
        if (version != 1) return 1;
        if (!input.isDirect() || !inputBounds(offset, width, elements, input.capacity())) return 2;
        if (!outputBounds(output, outputOffset, elements)) return 3;
        try {
            return (int) sum.invokeExact(version, segment(input, offset), width, elements, segment(output, outputOffset),
                    output.capacity() - outputOffset);
        } catch (Throwable problem) {
            throw failure(problem);
        }
    }

    void verifyClosedSegment() throws IOException {
        MemorySegment closed;
        try (var arena = Arena.ofConfined()) {
            closed = arena.allocate(1);
        }
        try (var arena = Arena.ofConfined()) {
            var target = arena.allocate(8);
            int status = (int) sum.invokeExact(1, closed, 1, 1, target, 8);
            throw new IOException("closed_segment_status_" + status);
        } catch (IllegalStateException expected) {
            // The linker rejects the scope before passing an address to native code.
        } catch (Throwable problem) {
            throw failure(problem);
        }
    }

    @Override public void crashFixture() throws IOException {
        try {
            link("crash_fixture", FunctionDescriptor.ofVoid()).invokeExact();
        } catch (Throwable problem) {
            throw failure(problem);
        }
    }

    @Override public void close() { libraryArena.close(); }
}
