package org.kohmar.web.experiment.application;

import java.util.List;
import org.jspecify.annotations.Nullable;
import org.kohmar.web.experiment.domain.JobKey;
import org.kohmar.web.shared.domain.ValuedEnum;

public interface StudyAnalysis {
    enum Mode implements ValuedEnum<String> {
        ARCHITECTURE("architecture"), SINGLE_FACTOR("single_factor");

        private final String code;
        Mode(String code) { this.code = code; }
        @Override public String value() { return code; }
    }

    enum Metric implements ValuedEnum<String> {
        RTT("rtt_p50_ns"), NATIVE_ARRAY("native_array_p50_ns"),
        CPP_ENCODE("codec_cpp_encode_ns"), JAVA_ENCODE("codec_java_encode_ns");

        private final String code;
        Metric(String code) { this.code = code; }
        @Override public String value() { return code; }
    }

    record Filter(@Nullable Integer payloadBytes, @Nullable Integer offeredRate) {}

    String compare(JobKey control, List<JobKey> candidates, Mode mode, String factor, Filter filter, Metric metric);
}
