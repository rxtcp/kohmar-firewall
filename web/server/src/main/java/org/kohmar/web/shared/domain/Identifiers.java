package org.kohmar.web.shared.domain;

import java.util.UUID;
import java.util.regex.Pattern;

public final class Identifiers {
    private static final Pattern IDENTIFIER = Pattern.compile("[A-Za-z0-9_-]{1,64}");

    private Identifiers() {}

    public static boolean identifier(String value) {
        return IDENTIFIER.matcher(value).matches();
    }

    public static boolean uuid(String value) {
        try {
            return UUID.fromString(value).toString().equals(value);
        } catch (IllegalArgumentException invalid) {
            return false;
        }
    }
}
