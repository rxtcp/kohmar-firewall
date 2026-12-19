package org.kohmar.web.experiment.infrastructure.filesystem;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.TimeUnit;
import org.jspecify.annotations.Nullable;

public final class ObservationLog implements AutoCloseable {
    public record Block(String name, int bytes, int rows, String sha256) {
        public Block {
            if (!name.matches("block-[0-9]+[.]jsonl") || rows <= 0 || bytes < rows || bytes > 16 * 1024 * 1024)
                throw new IllegalArgumentException("block_descriptor");
        }

        public boolean intact(Path directory) throws IOException {
            var path = directory.resolve(name);
            return Files.isRegularFile(path, java.nio.file.LinkOption.NOFOLLOW_LINKS)
                    && Files.size(path) == bytes && digest(Files.readAllBytes(path)).equals(sha256);
        }
    }

    private final Path directory;
    private final int limit;
    private final ArrayBlockingQueue<byte[]> queue;
    private final List<Block> blocks = new ArrayList<>();
    private final Thread worker;
    private volatile boolean closing;
    private volatile @Nullable IOException failure;
    private volatile long written;
    private long offered;

    public ObservationLog(Path directory, int capacity, int blockBytes) throws IOException {
        if (blockBytes < 2 || blockBytes > 16 * 1024 * 1024) throw new IllegalArgumentException("block_bytes");
        this.directory = Files.createDirectories(directory);
        limit = blockBytes;
        queue = new ArrayBlockingQueue<>(capacity);
        worker = Thread.ofPlatform().name("observation-log").start(this::consume);
    }

    public synchronized boolean offer(byte[] line) {
        if (closing) throw new IllegalStateException("closed");
        offered++;
        if (failure != null || line.length == 0 || line.length >= limit) return false;
        for (byte b : line) if (b == '\n' || b == '\r') return false;
        return queue.offer(line.clone());
    }

    public synchronized long missing() {
        if (worker.isAlive()) throw new IllegalStateException("still_writing");
        return offered - written;
    }

    public List<Block> blocks() {
        if (worker.isAlive()) throw new IllegalStateException("still_writing");
        return List.copyOf(blocks);
    }

    private static String digest(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    private void save(ByteArrayOutputStream buffer, int rows) throws IOException {
        byte[] bytes = buffer.toByteArray();
        String name = "block-" + blocks.size() + ".jsonl";
        Files.write(directory.resolve(name), bytes, StandardOpenOption.CREATE_NEW);
        blocks.add(new Block(name, bytes.length, rows, digest(bytes)));
        written += rows;
        buffer.reset();
    }

    private void consume() {
        try {
            var buffer = new ByteArrayOutputStream();
            int rows = 0;
            while (!closing || !queue.isEmpty()) {
                var line = queue.poll(10, TimeUnit.MILLISECONDS);
                if (line == null) continue;
                if (line.length >= limit - buffer.size()) {
                    save(buffer, rows);
                    rows = 0;
                }
                buffer.writeBytes(line);
                buffer.write('\n');
                rows++;
            }
            if (rows != 0) save(buffer, rows);
        } catch (InterruptedException stopped) {
            Thread.currentThread().interrupt();
            failure = new IOException("interrupted", stopped);
        } catch (IOException | RuntimeException error) {
            failure = new IOException("observation_write", error);
        }
    }

    @Override
    public void close() throws IOException {
        synchronized (this) {
            closing = true;
        }
        boolean interrupted = false;
        while (worker.isAlive()) {
            try {
                worker.join();
            } catch (InterruptedException stopped) {
                interrupted = true;
            }
        }
        if (interrupted) Thread.currentThread().interrupt();
        if (failure != null) throw failure;
    }
}
