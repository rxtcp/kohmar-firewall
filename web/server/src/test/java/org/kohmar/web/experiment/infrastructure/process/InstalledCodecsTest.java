package org.kohmar.web.experiment.infrastructure.process;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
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
        if (System.getenv("KOHMAR_TEST_PROTOBUF") == null) return List.of();
        return List.of(DynamicTest.dynamicTest("missing protobuf runtime leaves JSON usable", this::checkRuntime));
    }

    private void checkRuntime() throws IOException {
        var build = Path.of(Objects.requireNonNull(System.getenv("KOHMAR_TEST_INTERACTION_BUILD")));
        var installed = new InstalledCodecs(build, root);
        assertThat(installed.available(CodecFormat.PROTOBUF)).isFalse();
        Files.createSymbolicLink(root.resolve("tools"), Path.of("../../tools").toRealPath());
        Files.createSymbolicLink(root.resolve("contracts"), Path.of("../../contracts").toRealPath());
        var libs = root.resolve("web/server/build/libs");
        var runtime = Files.createDirectories(libs.resolve("agent-libs"));
        var actual = Path.of("build/libs").toRealPath();
        Files.copy(actual.resolve("benchmark-agent.jar"), libs.resolve("benchmark-agent.jar"));
        try (var files = Files.list(actual.resolve("agent-libs"))) {
            for (var file : files.toList()) {
                if (!file.getFileName().toString().equals("protobuf-java.jar"))
                    Files.copy(file, runtime.resolve(file.getFileName()));
            }
        }
        assertThat(installed.available(CodecFormat.PROTOBUF)).isFalse();
        assertThat(installed.available(CodecFormat.JSON)).isTrue();
        Files.copy(actual.resolve("agent-libs/protobuf-java.jar"), runtime.resolve("protobuf-java.jar"));
        assertThat(installed.available(CodecFormat.PROTOBUF)).isTrue();
        Files.writeString(runtime.resolve("protobuf-java.jar"), "unusable");
        assertThat(installed.available(CodecFormat.PROTOBUF)).isFalse();
        assertThat(installed.available(CodecFormat.JSON)).isTrue();
    }
}
