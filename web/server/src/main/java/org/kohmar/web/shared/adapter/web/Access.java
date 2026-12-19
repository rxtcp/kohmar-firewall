package org.kohmar.web.shared.adapter.web;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.jspecify.annotations.Nullable;
import org.kohmar.web.shared.domain.Identifiers;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.databind.ObjectMapper;

@Component
public class Access implements UserDetailsService {
    public record Account(@JsonProperty("passwordHash") @Nullable String passwordHash, List<String> devices,
                          boolean operator, boolean administrator) {
        @JsonCreator
        static Account read(@JsonProperty("passwordHash") @Nullable String hash,
                            @JsonProperty("devices") List<String> devices,
                            @JsonProperty("operator") @Nullable Boolean operator,
                            @JsonProperty("administrator") @Nullable Boolean administrator) {
            boolean admin = Boolean.TRUE.equals(administrator);
            return new Account(hash, devices, admin || Boolean.TRUE.equals(operator), admin);
        }

        public String role() {
            return administrator ? "ADMIN" : operator ? "OPERATOR" : "OBSERVER";
        }
    }

    record Registration(Map<String, String> devices, Map<String, Account> accounts, @Nullable String browser) {
        Registration {
            if (accounts.isEmpty()) {
                // Standalone experiments can run without any registered devices.
                accounts = Map.of("operator", new Account(null, List.of(), false, false));
            }
        }

        String browserName() {
            if (browser != null) return browser;
            return accounts.size() == 1 ? accounts.keySet().iterator().next() : "operator";
        }
    }

    private final Registration registration;
    private final String browser;

    Access(ObjectMapper mapper, @Value("${kohmar.access}") Path path) throws IOException {
        registration = Files.exists(path) ? mapper.readValue(path.toFile(), Registration.class)
                : new Registration(Map.of(), Map.of(), null);
        registration.devices().forEach((id, fingerprint) -> {
            if (!Identifiers.identifier(id) || !fingerprint.matches("[0-9a-f]{64}")) {
                throw new IllegalArgumentException("Invalid device registration");
            }
        });
        registration.accounts().forEach((name, account) -> {
            String hash = account.passwordHash();
            if (!Identifiers.identifier(name) || (hash != null && !hash.startsWith("{bcrypt}"))
                    || !registration.devices().keySet().containsAll(account.devices())) {
                throw new IllegalArgumentException("Invalid browser account registration");
            }
        });
        browser = registration.browserName();
        if (!registration.accounts().containsKey(browser)) {
            throw new IllegalArgumentException("Unknown browser account. Set browser in access.json");
        }
    }

    public String browser() {
        return browser;
    }

    @Override
    public UserDetails loadUserByUsername(String username) {
        Account account = account(username);
        String hash = account.passwordHash();
        if (hash == null) throw new UsernameNotFoundException("No password registered");
        return User.withUsername(username).password(hash).roles(account.role()).build();
    }

    public Account account(String username) {
        return Optional.ofNullable(registration.accounts().get(username))
                .orElseThrow(() -> new UsernameNotFoundException("Unknown account"));
    }

    public void browserDevice(String username, String device) {
        if (!account(username).devices().contains(device)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Device unavailable to this account");
        }
    }

    public void verifyDevice(String device, HttpServletRequest request) throws GeneralSecurityException {
        var certificates = (X509Certificate[]) request.getAttribute("jakarta.servlet.request.X509Certificate");
        String expected = registration.devices().get(device);
        if (!request.isSecure() || certificates == null || certificates.length == 0 || expected == null) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Device certificate required");
        }
        certificates[0].checkValidity();
        byte[] actual = MessageDigest.getInstance("SHA-256").digest(certificates[0].getEncoded());
        if (!MessageDigest.isEqual(HexFormat.of().parseHex(expected), actual)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Device certificate does not match");
        }
    }
}
