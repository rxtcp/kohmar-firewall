package org.kohmar.web;

import io.zonky.test.db.postgres.embedded.EmbeddedPostgres;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

@SpringBootTest
public abstract class PostgresTest {
    private static final EmbeddedPostgres POSTGRES = startDatabase();
    private static final Path DATA = createDataDirectory();

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", () -> POSTGRES.getJdbcUrl("postgres", "postgres"));
        registry.add("spring.datasource.username", () -> "postgres");
        registry.add("kohmar.data", DATA::toString);
        registry.add("kohmar.interaction.dispatch", () -> "false");
    }

    private static EmbeddedPostgres startDatabase() {
        try {
            return EmbeddedPostgres.start();
        } catch (IOException failure) {
            throw new UncheckedIOException(failure);
        }
    }

    private static Path createDataDirectory() {
        try {
            return Files.createTempDirectory("kohmar-web-jdbc-");
        } catch (IOException failure) {
            throw new UncheckedIOException(failure);
        }
    }
}
