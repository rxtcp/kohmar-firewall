package org.kohmar.web.shared.adapter.web;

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
    public record Account(@JsonProperty("passwordHash") String passwordHash, List<String> devices, boolean operator) {}
    record Registration(Map<String, String> devices, Map<String, Account> accounts) {}

    private final Registration registration;

    Access(ObjectMapper mapper, @Value("${kohmar.access}") Path path) throws IOException {
        registration = Files.exists(path) ? mapper.readValue(path.toFile(), Registration.class)
                : new Registration(Map.of(), Map.of());
        registration.devices().forEach((id, fingerprint) -> {
            if (!Identifiers.identifier(id) || !fingerprint.matches("[0-9a-f]{64}")) {
                throw new IllegalArgumentException("Invalid device registration");
            }
        });
        registration.accounts().forEach((name, account) -> {
            if (!Identifiers.identifier(name) || !account.passwordHash().startsWith("{bcrypt}")
                    || !registration.devices().keySet().containsAll(account.devices())) {
                throw new IllegalArgumentException("Invalid browser account registration");
            }
        });
    }

    @Override
    public UserDetails loadUserByUsername(String username) {
        Account account = account(username);
        return User.withUsername(username).password(account.passwordHash())
                .roles(account.operator() ? "OPERATOR" : "OBSERVER").build();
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
