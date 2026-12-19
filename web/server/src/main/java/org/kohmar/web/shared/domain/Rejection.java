package org.kohmar.web.shared.domain;

public final class Rejection extends RuntimeException {
    public enum Reason { INVALID, UNAVAILABLE, CONFLICT, CAPACITY }

    private final Reason reason;

    public Rejection(Reason reason, String message) {
        super(message);
        this.reason = reason;
    }

    public Reason reason() {
        return reason;
    }
}
