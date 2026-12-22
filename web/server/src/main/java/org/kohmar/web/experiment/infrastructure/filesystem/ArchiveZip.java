package org.kohmar.web.experiment.infrastructure.filesystem;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.DigestInputStream;
import java.security.DigestOutputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.apache.commons.compress.archivers.zip.ZipFile;
import org.kohmar.web.experiment.domain.Study.Rejected;

final class ArchiveZip {
    static final long MAX_ARCHIVE = 512L << 20;
    static final long MAX_ENTRY = 64L << 20;
    static final long MAX_EXPANDED = 1L << 30;
    // Keep the v1 archive below the ZIP64 entry-count boundary, including the checksum index.
    private static final int MAX_FILES = 60000;
    private static final long MAX_CHECKSUMS = (MAX_FILES - 1L) * (256 + 67);
    private static final String CHECKSUMS = "checksums.sha256";

    private ArchiveZip() {}

    @FunctionalInterface interface Content { void write(OutputStream target) throws IOException; }

    static final class Writer implements AutoCloseable {
        private final ZipOutputStream zip;
        private final Map<String, String> checksums = new LinkedHashMap<>();
        private long total;
        private long checksumBytes;

        Writer(Path path) throws IOException { zip = new ZipOutputStream(Files.newOutputStream(path)); }

        void entry(String name, byte[] bytes) throws IOException {
            entry(name, bytes.length, stream -> stream.write(bytes));
        }

        void entry(String name, long size, Content content) throws IOException {
            name(name);
            long indexBytes = checksumBytes + name.length() + 67;
            if (checksums.size() >= MAX_FILES - 1 || size < 0 || size > MAX_ENTRY || total + size + indexBytes > MAX_EXPANDED)
                throw new Rejected("quota", "archive");
            if (name.equals(CHECKSUMS) || checksums.containsKey(name)) throw new Rejected("integrity", "archive_entry");
            total += size;
            checksumBytes = indexBytes;
            zip.putNextEntry(new ZipEntry(name));
            var digest = digest();
            content.write(new DigestOutputStream(zip, digest));
            zip.closeEntry();
            checksums.put(name, hex(digest));
        }

        void finish() throws IOException {
            var list = new StringBuilder();
            checksums.forEach((name, sum) -> list.append(sum).append("  ").append(name).append('\n'));
            zip.putNextEntry(new ZipEntry(CHECKSUMS));
            zip.write(list.toString().getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
            zip.finish();
        }

        @Override public void close() throws IOException { zip.close(); }
    }

    static void upload(InputStream input, Path archive) throws IOException {
        try (var output = Files.newOutputStream(archive)) {
            byte[] buffer = new byte[65536];
            long total = 0;
            for (int count; (count = input.read(buffer)) >= 0;) {
                if ((total += count) > MAX_ARCHIVE) throw new Rejected("size", "archive");
                output.write(buffer, 0, count);
            }
        }
    }

    static Map<String, String> unpack(Path archive, Path target) throws IOException {
        int expectedEntries = entryCount(archive);
        var actual = new LinkedHashMap<String, String>();
        long total = 0;
        int seen = 0;
        try (var zip = ZipFile.builder().setPath(archive).get()) {
            var entries = zip.getEntries();
            while (entries.hasMoreElements()) {
                var entry = entries.nextElement();
                var name = entry.getName();
                if (++seen > expectedEntries || entry.isDirectory() || entry.isUnixSymlink() || actual.containsKey(name)
                        || entry.getMethod() != ZipEntry.STORED && entry.getMethod() != ZipEntry.DEFLATED)
                    throw new Rejected("integrity", "archive_entry");
                name(name);
                long size = entry.getSize();
                if (size < 0 || size > MAX_ENTRY || (name.equals(CHECKSUMS) && size > MAX_CHECKSUMS)
                        || (total += size) > MAX_EXPANDED) throw new Rejected("quota", "archive");
                var file = ExperimentPaths.within(target, name);
                Files.createDirectories(file.getParent());
                var digest = digest();
                try (var input = new DigestInputStream(zip.getInputStream(entry), digest);
                     var output = Files.newOutputStream(file, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
                    Storage.copyExactly(input, output, size);
                }
                actual.put(name, hex(digest));
            }
        }
        if (seen != expectedEntries || actual.remove(CHECKSUMS) == null) throw new Rejected("integrity", "checksums");
        var declared = checksums(target.resolve(CHECKSUMS));
        if (!actual.equals(declared)) throw new Rejected("integrity", "checksums");
        return Map.copyOf(actual);
    }

    static Map<String, String> checksums(Path index) throws IOException {
        var listed = new LinkedHashMap<String, String>();
        try (var reader = Files.newBufferedReader(index, StandardCharsets.UTF_8)) {
            for (String line; (line = reader.readLine()) != null;) {
                if (line.length() < 67 || !line.substring(0, 64).matches("[0-9a-f]{64}") || !line.startsWith("  ", 64)
                        || listed.size() >= MAX_FILES - 1) throw new Rejected("integrity", "checksums");
                var name = line.substring(66);
                name(name);
                if (listed.putIfAbsent(name, line.substring(0, 64)) != null) throw new Rejected("integrity", "checksums");
            }
        }
        return listed;
    }

    static void name(String name) {
        if (name.length() > 256 || !name.matches("[A-Za-z0-9._/-]+") || name.startsWith("/") || name.endsWith("/"))
            throw new Rejected("integrity", "archive_path");
        var segments = name.split("/", -1);
        if (segments.length > 9) throw new Rejected("integrity", "archive_path");
        for (String segment : segments) if (segment.isEmpty() || segment.length() > 80 || segment.equals(".") || segment.equals(".."))
            throw new Rejected("integrity", "archive_path");
    }

    static String checksum(Path file) throws IOException {
        var digest = digest();
        try (var input = new DigestInputStream(Files.newInputStream(file), digest)) {
            input.transferTo(OutputStream.nullOutputStream());
        }
        return hex(digest);
    }

    static MessageDigest digest() {
        try { return MessageDigest.getInstance("SHA-256"); }
        catch (NoSuchAlgorithmException unavailable) { throw new IllegalStateException(unavailable); }
    }

    static String hex(MessageDigest digest) { return HexFormat.of().formatHex(digest.digest()); }

    private static int entryCount(Path archive) throws IOException {
        try (var input = FileChannel.open(archive, StandardOpenOption.READ)) {
            long size = input.size();
            if (size < 22 || size > MAX_ARCHIVE) throw new Rejected("size", "archive");
            int length = (int) Math.min(size, 65557);
            var tail = ByteBuffer.allocate(length).order(ByteOrder.LITTLE_ENDIAN);
            input.position(size - length);
            while (tail.hasRemaining() && input.read(tail) >= 0) { }
            for (int i = length - 22; i >= 0; i--) {
                if (tail.getInt(i) != 0x06054b50 || Short.toUnsignedInt(tail.getShort(i + 20)) != length - i - 22) continue;
                int count = Short.toUnsignedInt(tail.getShort(i + 10));
                long directorySize = Integer.toUnsignedLong(tail.getInt(i + 12));
                long directoryOffset = Integer.toUnsignedLong(tail.getInt(i + 16));
                if (tail.getInt(i + 4) != 0 || Short.toUnsignedInt(tail.getShort(i + 8)) != count
                        || count < 1 || count > MAX_FILES || directoryOffset + directorySize != size - length + i)
                    throw new Rejected("integrity", "archive_index");
                return count;
            }
            throw new Rejected("integrity", "archive_index");
        }
    }
}
