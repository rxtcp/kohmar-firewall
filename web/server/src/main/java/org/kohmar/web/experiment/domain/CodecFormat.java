package org.kohmar.web.experiment.domain;

import org.kohmar.web.shared.domain.ValuedEnum;

public enum CodecFormat implements ValuedEnum<String> {
    JSON("K01", "json"), PROTOBUF("K02", "protobuf");

    private final String id;
    private final String codec;

    CodecFormat(String id, String codec) {
        this.id = id;
        this.codec = codec;
    }

    @Override public String value() { return id; }
    public String codec() { return codec; }

    public static CodecFormat require(String adapter) {
        return ValuedEnum.fromValue(CodecFormat.class, adapter).orElseThrow(() -> new Study.Rejected("invalid", "variants"));
    }
}
