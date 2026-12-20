package org.kohmar.web.experiment.domain;

import java.util.List;
import org.kohmar.web.shared.domain.ValuedEnum;

public enum Transport implements ValuedEnum<String> {
    HTTPS_JSON("T01", "https", CodecFormat.JSON, List.of("poll-v1", "controlled")),
    HTTPS_PROTO("T02", "https", CodecFormat.PROTOBUF, List.of("controlled")),
    WSS_JSON("T03", "wss", CodecFormat.JSON, List.of("controlled")),
    WSS_PROTO("T04", "wss", CodecFormat.PROTOBUF, List.of("controlled")),
    GRPC("T05", "grpc", CodecFormat.PROTOBUF, List.of("controlled")),
    UDS("T06", "uds", CodecFormat.PROTOBUF, List.of("local")),
    MMAP("T07", "mmap", CodecFormat.PROTOBUF, List.of("local"));

    private final String id;
    private final String protocol;
    private final CodecFormat format;
    private final List<String> profiles;

    Transport(String id, String protocol, CodecFormat format, List<String> profiles) {
        this.id = id;
        this.protocol = protocol;
        this.format = format;
        this.profiles = profiles;
    }

    @Override public String value() { return id; }
    public String protocol() { return protocol; }
    public String codec() { return format.codec(); }
    public List<String> profiles() { return profiles; }
    public boolean local() { return this == UDS || this == MMAP; }

    public static Transport require(String id, String codec, String profile) {
        return ValuedEnum.fromValue(Transport.class, id)
                .filter(item -> item.codec().equals(codec) && item.profiles.contains(profile))
                .orElseThrow(() -> new Study.Rejected("invalid", "variants"));
    }
}
