package org.kohmar.web.experiment.infrastructure.process;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.io.TempDir;

import static org.assertj.core.api.Assertions.assertThat;

class InstalledNativeCallsTest {
    @TempDir Path directory;

    @TestFactory
    List<DynamicTest> agentCalls() {
        if (System.getenv("KOHMAR_TEST_NATIVE") == null) return List.of();
        var adapters = System.getenv("KOHMAR_TEST_JNA") == null ? List.of("T08", "T09") : List.of("T08", "T09", "T11");
        return adapters.stream()
                .map(adapter -> DynamicTest.dynamicTest(adapter + " validates the C ABI", () -> checkAdapter(adapter)))
                .toList();
    }

    private void checkAdapter(String adapter) throws Exception {
        var build = Path.of(Objects.requireNonNull(System.getenv("KOHMAR_TEST_INTERACTION_BUILD"))).toRealPath();
        probe(adapter, build.resolve("libbenchmark_native.so"), true, "");
        probe(adapter, build.resolve("libbenchmark_native_wrong_abi.so"), true, "native_abi");
        if (!adapter.equals("T08"))
            probe(adapter, build.resolve("libbenchmark_native.so"), false, "IllegalCallerException");
    }

    private void probe(String adapter, Path library, boolean allowNative, String expectedError) throws Exception {
        var java = Path.of(Objects.requireNonNull(System.getProperty("java.home")), "bin", "java");
        var jar = Path.of("build", "libs", "benchmark-agent.jar").toRealPath();
        var log = Files.createTempFile(directory, adapter, ".log");
        var access = allowNative ? "--enable-native-access=ALL-UNNAMED" : "--illegal-native-access=deny";
        var agent = new ProcessBuilder(java.toString(), "-XX:ActiveProcessorCount=2", "-XX:-CreateCoredumpOnCrash",
                "-Xcheck:jni", access, "-jar", jar.toString(), "probe", adapter, library.toString())
                .directory(directory.toFile()).redirectErrorStream(true).redirectOutput(log.toFile()).start();
        try {
            assertThat(agent.waitFor(20, TimeUnit.SECONDS)).as("probe completed").isTrue();
            var diagnostics = Files.readString(log);
            var warnings = diagnostics.lines().filter(line -> line.startsWith("WARNING in native method")).toList();
            if (adapter.equals("T11") && !warnings.isEmpty()) {
                assertThat(warnings).containsExactly("WARNING in native method: JNI call made without checking exceptions "
                        + "when required to from CallStaticObjectMethod");
                assertThat(diagnostics).contains("com.sun.jna.Native.loadNativeDispatchLibraryFromClasspath");
            } else assertThat(warnings).isEmpty();
            if (expectedError.isEmpty()) assertThat(agent.exitValue()).as(diagnostics).isZero();
            else {
                assertThat(agent.exitValue()).isNotZero();
                assertThat(diagnostics).contains(expectedError);
            }
        } finally {
            if (agent.isAlive()) agent.destroyForcibly().waitFor(5, TimeUnit.SECONDS);
        }
    }
}
