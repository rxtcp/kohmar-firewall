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
    MMAP("T07", "mmap", CodecFormat.PROTOBUF, List.of("local")),
    JNI("T08", "jni", "bytes", List.of("local")),
    FFM("T09", "ffm", "bytes", List.of("local")),
    MQTT("T10", "mqtt", CodecFormat.PROTOBUF, List.of("mqtt-qos0", "mqtt-qos1", "mqtt-qos2")),
    JNA("T11", "jna", "bytes", List.of("local")),
    UDS_JSON("T12", "uds", CodecFormat.JSON, List.of("local")),
    GRPC_UDS("T13", "grpc_uds", CodecFormat.PROTOBUF, List.of("local")),
    HTTPS_LONG_POLL("T14", "https_long_poll", CodecFormat.JSON, List.of("long-poll")),
    SSE_REST("T15", "sse_rest", CodecFormat.JSON, List.of("sse-rest")),
    TCP_PROTO("T16", "tcp", CodecFormat.PROTOBUF, List.of("controlled")),
    GRPC_UNARY("T17", "grpc_unary", CodecFormat.PROTOBUF, List.of("unary-reuse", "unary-cold")),
    ZMQ("T18", "zmq", CodecFormat.PROTOBUF, List.of("controlled")),
    QUIC("T19", "quic", CodecFormat.PROTOBUF, List.of("controlled")),
    RABBIT("T20", "rabbitmq", CodecFormat.PROTOBUF, List.of("rabbit-durable")),
    KAFKA("T21", "kafka", CodecFormat.PROTOBUF, List.of("kafka-ordered")),
    NATS("T22", "nats", CodecFormat.PROTOBUF, List.of("nats-core", "nats-jetstream"));

    private final String id;
    private final String protocol;
    private final String codec;
    private final List<String> profiles;

    Transport(String id, String protocol, CodecFormat format, List<String> profiles) {
        this(id, protocol, format.codec(), profiles);
    }

    Transport(String id, String protocol, String codec, List<String> profiles) {
        this.id = id;
        this.protocol = protocol;
        this.codec = codec;
        this.profiles = profiles;
    }

    @Override public String value() { return id; }
    public String protocol() { return protocol; }
    public String codec() { return codec; }
    public List<String> profiles() { return profiles; }
    public boolean local() { return this == UDS || this == UDS_JSON || this == MMAP || this == GRPC_UDS || nativeCall(); }

    public boolean grpc() { return this == GRPC || this == GRPC_UDS || this == GRPC_UNARY; }

    public boolean nativeCall() { return this == JNI || this == FFM || this == JNA; }

    public static Transport require(String id, String codec, String profile) {
        return ValuedEnum.fromValue(Transport.class, id)
                .filter(item -> item.codec().equals(codec) && item.profiles.contains(profile))
                .orElseThrow(() -> new Study.Rejected("invalid", "variants"));
    }
}
