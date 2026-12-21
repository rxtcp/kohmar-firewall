package org.kohmar.web.experiment.infrastructure.benchmark;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import org.kohmar.agent.flat.Envelope;

// Verify the generated v1 layout before the generated Java accessors borrow the frame.
final class FlatBuffersStructure {
    static final int MAX_FIELDS = 24;
    private static final int MAX_FRAME = 262144;

    private FlatBuffersStructure() {}

    private static void require(boolean valid) {
        if (!valid) throw new Codec.RejectedInput("flatbuffers");
    }

    private static void range(ByteBuffer data, long start, long length) {
        require(start >= 0 && length >= 0 && start + length <= data.limit());
    }

    private static int pointer(ByteBuffer data, int slot) {
        range(data, slot, 4);
        int delta = data.getInt(slot);
        long start = slot + (long) delta;
        require(delta > 0 && (start & 3) == 0);
        range(data, start, 4);
        return (int) start;
    }

    private record Table(ByteBuffer data, int start, int vtable, int vtableSize, int tableSize) {
        static Table at(ByteBuffer data, int start) {
            range(data, start, 4);
            long vtable = start - (long) data.getInt(start);
            range(data, vtable, 4);
            int vtableSize = Short.toUnsignedInt(data.getShort((int) vtable));
            int tableSize = Short.toUnsignedInt(data.getShort((int) vtable + 2));
            require(vtable != start && (vtable & 1) == 0 && vtableSize >= 4 && (vtableSize & 1) == 0
                    && tableSize >= 4);
            range(data, vtable, vtableSize);
            range(data, start, tableSize);
            return new Table(data, start, (int) vtable, vtableSize, tableSize);
        }

        int field(int index, int width, boolean required) {
            int slot = 4 + 2 * index;
            int relative = slot < vtableSize ? Short.toUnsignedInt(data.getShort(vtable + slot)) : 0;
            if (relative == 0) {
                require(!required);
                return 0;
            }
            int position = start + relative;
            require(relative >= 4 && relative + width <= tableSize && position % width == 0);
            return position;
        }

        int offset(int index, boolean required) {
            int slot = field(index, 4, required);
            return slot == 0 ? 0 : pointer(data, slot);
        }

        void string(int index, boolean required) {
            int start = offset(index, required);
            if (start == 0) return;
            int length = data.getInt(start);
            require(length >= 0);
            range(data, start + 4, length + 1L);
            require(data.get(start + 4 + length) == 0);
        }
    }

    private static int vector(ByteBuffer data, int start, int width, int limit) {
        int count = data.getInt(start);
        require(count >= 0 && count <= limit);
        range(data, start + 4, (long) count * width);
        return count;
    }

    private static void value(ByteBuffer data, int start) {
        var value = Table.at(data, start);
        value.field(0, 1, true);
        value.field(1, 8, false);
        value.string(2, false);
        int bytes = value.offset(3, false);
        if (bytes != 0) vector(data, bytes, 1, 65536);
        int weights = value.offset(4, false);
        if (weights != 0) require(vector(data, weights, 4, 8) == 8);
    }

    static void validate(byte[] frame) {
        require(frame.length >= 12 && frame.length <= MAX_FRAME);
        var data = ByteBuffer.wrap(frame).order(ByteOrder.LITTLE_ENDIAN);
        require(Envelope.EnvelopeBufferHasIdentifier(data));
        var root = Table.at(data, pointer(data, 0));
        root.field(0, 4, true);
        root.field(1, 1, true);
        root.string(2, true);
        root.string(3, true);
        root.field(4, 8, true);
        root.string(5, true);
        root.field(6, 4, true);
        root.field(7, 4, true);
        root.string(8, true);
        int body = root.offset(9, true);
        int count = vector(data, body, 4, MAX_FIELDS);
        for (int i = 0; i < count; i++) value(data, pointer(data, body + 4 + i * 4));
    }
}
