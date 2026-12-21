package org.kohmar.web.device.adapter.web;

import java.io.IOException;
import java.io.InputStream;
import tools.jackson.databind.node.ObjectNode;

interface DeviceProtobuf {
    String MEDIA_TYPE = "application/x-kohmar-device-protobuf";

    ObjectNode read(InputStream input) throws IOException;

    byte[] encode(ObjectNode frame);
}
