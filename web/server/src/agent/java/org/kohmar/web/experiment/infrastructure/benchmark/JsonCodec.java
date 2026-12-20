package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.ByteArrayOutputStream;
import tools.jackson.core.json.JsonWriteFeature;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

final class JsonCodec implements Codec {
    private static final JsonMapper JSON = JsonMapper.builder()
            .enable(JsonWriteFeature.COMBINE_UNICODE_SURROGATES_IN_UTF8).build();
    private final Buffer buffer = new Buffer();
    private ObjectNode source = JSON.createObjectNode();

    private static final class Buffer extends ByteArrayOutputStream {
        Frame frame() { return new Frame(buf, count); }
    }

    @Override public String id() { return "K01"; }

    @Override public void prepare(ObjectNode value) {
        source = (ObjectNode) JSON.readTree(Contract.canonical(value));
    }

    @Override public Frame encode(boolean reuse) {
        var destination = reuse ? buffer : new Buffer();
        destination.reset();
        JSON.writeValue(destination, source);
        return destination.frame();
    }

    @Override public int materialize(byte[] frame) {
        return JSON.readTree(frame).path("content_sha256").asText().charAt(0);
    }

    @Override public byte[] logical(byte[] frame) {
        return Contract.canonical(JSON.readTree(frame));
    }
}
