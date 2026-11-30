package io.github.yashringe.reachability.application.port;

import java.io.Serial;

/** A file given by the user cannot be used. The message is meant for the user. */
public class InputException extends Exception {

    @Serial
    private static final long serialVersionUID = 1L;

    public InputException(String message) {
        super(message);
    }

    public InputException(String message, Throwable cause) {
        super(message, cause);
    }
}
