package org.kohmar.web.device.domain;

import org.jspecify.annotations.Nullable;

public record HistoryPoint(long time, int samples, int alerts,
                           @Nullable Double inBps, @Nullable Double outBps,
                           @Nullable Double allowedPps, @Nullable Double blockedPps,
                           @Nullable Double cpuPercent, @Nullable Double memoryPercent) {}
