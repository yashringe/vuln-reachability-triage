package io.github.yashringe.reachability.domain.model;

public enum Verdict {
    /** A call path from the application to a vulnerable method exists. */
    REACHABLE,
    /** Unknown symbols, incomplete analysis or a model-derived symbol without a path: treat as affected. */
    UNKNOWN,
    /** Reviewed vulnerable methods are not reachable from the application in the analysed code. */
    NOT_REACHABLE
}
