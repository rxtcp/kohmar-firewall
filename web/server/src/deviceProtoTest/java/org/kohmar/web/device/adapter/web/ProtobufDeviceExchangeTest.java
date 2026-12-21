package org.kohmar.web.device.adapter.web;

import java.io.ByteArrayInputStream;
import org.junit.jupiter.api.Test;
import org.kohmar.web.device.adapter.web.wire.DeviceExchangeV1.ExchangeDocument;
import org.kohmar.web.device.adapter.web.wire.DeviceExchangeV1.ExchangeField;
import org.kohmar.web.device.adapter.web.wire.DeviceExchangeV1.ExchangeValue;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.databind.ObjectMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ProtobufDeviceExchangeTest {
    private final ProtobufDeviceExchange wire = new ProtobufDeviceExchange();

    @Test
    void typedDocumentPreservesCommandsAndRejectsTruncation() throws Exception {
        var object = new ObjectMapper().createObjectNode().put("version", 1).put("sequence", 9007199254740993L);
        object.putArray("values").add(true).add(false).add(1.25).addNull().add("правило");
        byte[] encoded = wire.encode(object);
        assertThat(wire.read(new ByteArrayInputStream(encoded)).toString()).isEqualTo(object.toString());
        assertThatThrownBy(() -> wire.read(new ByteArrayInputStream(encoded, 0, encoded.length - 1)))
                .isInstanceOf(ResponseStatusException.class).hasMessageContaining("400");
    }

    @Test
    void duplicateKeysAndOversizedDeviceMessagesAreRejected() {
        var outer = ExchangeDocument.newBuilder();
        var field = ExchangeField.newBuilder().setKey("device_id")
                .setValue(ExchangeValue.newBuilder().setText("stand"));
        outer.getFrameBuilder().addFields(field).addFields(field);
        assertThatThrownBy(() -> wire.read(new ByteArrayInputStream(outer.build().toByteArray())))
                .isInstanceOf(ResponseStatusException.class).hasMessageContaining("400");
        assertThatThrownBy(() -> wire.read(new ByteArrayInputStream(new byte[DeviceProtocol.MAX_BYTES + 1])))
                .isInstanceOf(ResponseStatusException.class).hasMessageContaining("413");
    }
}
