package org.kohmar.web.shared.adapter.web;

import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

public final class ApiInput {
    private ApiInput() {}

    public static ResponseStatusException invalid() {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid protocol fields");
    }
}
