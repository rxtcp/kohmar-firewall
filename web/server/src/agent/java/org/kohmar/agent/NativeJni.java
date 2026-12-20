package org.kohmar.agent;

import java.nio.ByteBuffer;
import java.nio.file.Path;

public final class NativeJni {
    private NativeJni() {}

    public static void load(Path library) { System.load(library.toAbsolutePath().normalize().toString()); }
    public static native int abi();
    public static native int empty(int version);
    public static native int array(int version, byte[] input, int offset, int width, ByteBuffer output, int outputOffset);
    public static native int buffer(int version, ByteBuffer input, int offset, int width, int count, ByteBuffer output,
                                    int outputOffset);
    public static native void crashFixture();
}
