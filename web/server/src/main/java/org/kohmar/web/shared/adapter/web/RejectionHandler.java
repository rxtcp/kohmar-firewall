package org.kohmar.web.shared.adapter.web;

import org.kohmar.web.shared.domain.Rejection;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

@RestControllerAdvice
class RejectionHandler {
    @ExceptionHandler
    ProblemDetail rejected(Rejection failure) {
        var status = switch (failure.reason()) {
            case INVALID -> HttpStatus.BAD_REQUEST;
            case UNAVAILABLE -> HttpStatus.NOT_FOUND;
            case CONFLICT -> HttpStatus.CONFLICT;
            case CAPACITY -> HttpStatus.SERVICE_UNAVAILABLE;
        };
        return ProblemDetail.forStatusAndDetail(status, failure.getMessage());
    }
}
