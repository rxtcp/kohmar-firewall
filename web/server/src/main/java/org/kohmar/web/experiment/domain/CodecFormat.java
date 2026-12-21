package org.kohmar.web.experiment.domain;

import org.kohmar.web.shared.domain.ValuedEnum;

public enum CodecFormat implements ValuedEnum<String> {
    JSON("K01", "json", "benchmark_codec"),
    PROTOBUF("K02", "protobuf", "benchmark_codec_pb"),
    MESSAGEPACK("K03", "messagepack", "benchmark_codec_msgpack"),
    CBOR("K04", "cbor", "benchmark_codec_cbor"),
    FLATBUFFERS("K05", "flatbuffers", "benchmark_codec_flatbuffers"),
    CAPNP("K06", "capnp", "benchmark_codec_capnp"),
    BINARY("K07", "binary", "benchmark_codec_binary");

    private final String id;
    private final String codec;
    private final String executable;

    CodecFormat(String id, String codec, String executable) {
        this.id = id;
        this.codec = codec;
        this.executable = executable;
    }

    @Override public String value() { return id; }
    public String codec() { return codec; }
    public String executable() { return executable; }
    public int operations() { return this == FLATBUFFERS || this == CAPNP ? 6 : 4; }

    public static CodecFormat require(String adapter) {
        return ValuedEnum.fromValue(CodecFormat.class, adapter).orElseThrow(() -> new Study.Rejected("invalid", "variants"));
    }
}
