package org.kohmar.web.experiment.infrastructure.process;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.io.TempDir;
import org.kohmar.web.experiment.domain.CodecFormat;

import static org.assertj.core.api.Assertions.assertThat;

class InstalledCodecsTest {
    @TempDir Path root;

    @TestFactory
    List<DynamicTest> realLibraries() {
        var tests = new ArrayList<DynamicTest>();
        if (System.getenv("KOHMAR_TEST_PROTOBUF") != null)
            tests.add(DynamicTest.dynamicTest("missing protobuf runtime leaves JSON usable",
                    () -> checkRuntime(CodecFormat.PROTOBUF, "protobuf-java.jar")));
        if (System.getenv("KOHMAR_TEST_MSGPACK") != null)
            tests.add(DynamicTest.dynamicTest("missing MessagePack runtime leaves JSON usable",
                    () -> checkRuntime(CodecFormat.MESSAGEPACK, "msgpack-core-0.9.12.jar")));
        if (System.getenv("KOHMAR_TEST_CBOR") != null)
            tests.add(DynamicTest.dynamicTest("missing CBOR runtime leaves JSON usable",
                    () -> checkRuntime(CodecFormat.CBOR, "cbor-4.5.5.jar")));
        if (System.getenv("KOHMAR_TEST_FLATBUFFERS") != null)
            tests.add(DynamicTest.dynamicTest("missing FlatBuffers runtime leaves JSON usable",
                    () -> checkRuntime(CodecFormat.FLATBUFFERS, "flatbuffers-java-25.2.10.jar")));
        if (System.getenv("KOHMAR_TEST_CAPNP") != null)
            tests.add(DynamicTest.dynamicTest("missing Cap'n Proto runtime leaves JSON usable",
                    () -> checkRuntime(CodecFormat.CAPNP, "runtime-0.1.16.jar")));
        return tests;
    }

    private void checkRuntime(CodecFormat format, String library) throws IOException {
        var build = Path.of(Objects.requireNonNull(System.getenv("KOHMAR_TEST_INTERACTION_BUILD")));
        var directory = Files.createDirectory(root.resolve(format.value()));
        var installed = new InstalledCodecs(build, directory);
        assertThat(installed.available(format)).isFalse();
        Files.createSymbolicLink(directory.resolve("tools"), Path.of("../../tools").toRealPath());
        Files.createSymbolicLink(directory.resolve("contracts"), Path.of("../../contracts").toRealPath());
        var libs = directory.resolve("web/server/build/libs");
        var runtime = Files.createDirectories(libs.resolve("agent-libs"));
        var actual = Path.of("build/libs").toRealPath();
        Files.copy(actual.resolve("benchmark-agent.jar"), libs.resolve("benchmark-agent.jar"));
        try (var files = Files.list(actual.resolve("agent-libs"))) {
            for (var file : files.toList()) {
                if (!file.getFileName().toString().equals(library))
                    Files.copy(file, runtime.resolve(file.getFileName()));
            }
        }
        assertThat(installed.available(format)).isFalse();
        assertThat(installed.available(CodecFormat.JSON)).isTrue();
        Files.copy(actual.resolve("agent-libs").resolve(library), runtime.resolve(library));
        assertThat(installed.available(format)).isTrue();
        Files.writeString(runtime.resolve(library), "unusable");
        assertThat(installed.available(format)).isFalse();
        assertThat(installed.available(CodecFormat.JSON)).isTrue();
    }
}
