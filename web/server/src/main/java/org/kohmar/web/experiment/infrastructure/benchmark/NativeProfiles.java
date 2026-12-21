package org.kohmar.web.experiment.infrastructure.benchmark;

import java.util.Map;

public final class NativeProfiles {
    private static final Map<String, String> PROTOCOLS = Map.of("T08", "jni", "T09", "ffm", "T11", "jna");

    private NativeProfiles() {}

    public static boolean supports(String adapter) { return PROTOCOLS.containsKey(adapter); }

    public static String protocol(String adapter) {
        var protocol = PROTOCOLS.get(adapter);
        if (protocol == null) throw new IllegalArgumentException("native_adapter");
        return protocol;
    }
}
