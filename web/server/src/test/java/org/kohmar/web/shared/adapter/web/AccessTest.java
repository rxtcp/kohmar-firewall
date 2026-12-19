package org.kohmar.web.shared.adapter.web;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import tools.jackson.databind.ObjectMapper;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AccessTest {
    @TempDir Path directory;

    private Access registration(String json) throws IOException {
        return new Access(new ObjectMapper(), Files.writeString(directory.resolve("access.json"), json));
    }

    @Test
    void administratorsCanManageDevicesAndInspectAudit() throws IOException {
        var access = registration("""
                {"devices":{},"accounts":{"admin":{"devices":[],"administrator":true}}}
                """);
        assertTrue(access.account("admin").operator());
        assertEquals("ADMIN", access.account("admin").role());
    }

    @Test
    void existingLabKeepsItsOperatorAndAllowedDevicesWithoutSupplyingAPassword() throws IOException {
        var access = registration("""
                {"devices":{"lab":"%s"},"accounts":{
                    "operator":{"devices":["lab"],"operator":true,"passwordHash":"{bcrypt}legacy"}
                }}
                """.formatted("a".repeat(64)));
        assertEquals("operator", access.browser());
        assertTrue(access.account(access.browser()).operator());
        access.browserDevice(access.browser(), "lab");
    }

    @Test
    void singleCustomProfileKeepsItsNameAndDoesNotAcceptBasicLoginWithoutAHash() throws IOException {
        var access = registration("""
                {"devices":{},"accounts":{"research":{"devices":[],"operator":false}}}
                """);
        assertEquals("research", access.browser());
        assertFalse(access.account(access.browser()).operator());
        assertThrows(UsernameNotFoundException.class, () -> access.loadUserByUsername("research"));
    }

    @Test
    void multipleProfilesDefaultToOperatorRegardlessOfOrder() throws IOException {
        var access = registration("""
                {"devices":{},"accounts":{
                    "viewer":{"devices":[],"operator":false},
                    "operator":{"devices":[],"operator":true}
                }}
                """);
        assertEquals("operator", access.browser());
        assertEquals("OPERATOR", access.account(access.browser()).role());
    }

    @Test
    void configuredObserverTakesPrecedenceOverOperator() throws IOException {
        var access = registration("""
                {"devices":{},"browser":"viewer","accounts":{
                    "operator":{"devices":[],"operator":true},
                    "viewer":{"devices":[],"operator":false}
                }}
                """);
        assertEquals("viewer", access.browser());
        assertFalse(access.account(access.browser()).operator());
    }

    @Test
    void unknownBrowserProfileDoesNotFallBackToOperator() {
        assertThrows(IllegalArgumentException.class, () -> registration("""
                {"devices":{},"browser":"missing","accounts":{"operator":{"devices":[],"operator":true}}}
                """));
    }
}
