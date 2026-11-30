package io.github.yashringe.reachability.application.port;

import io.github.yashringe.reachability.domain.model.Advisory;
import io.github.yashringe.reachability.domain.model.Coordinates;

import java.io.Serial;
import java.util.Collection;
import java.util.List;
import java.util.Map;

/** Known vulnerabilities for package versions, e.g. from OSV. */
public interface AdvisorySource {

    /**
     * @return advisories affecting each of the given versions; versions without advisories may be missing
     */
    Map<Coordinates, List<Advisory>> advisoriesFor(Collection<Coordinates> coordinates) throws LookupException;

    /** The advisory database could not be queried. Never swallowed: a failed lookup is not "no vulnerabilities". */
    class LookupException extends Exception {

        @Serial
        private static final long serialVersionUID = 1L;

        public LookupException(String message, Throwable cause) {
            super(message, cause);
        }
    }
}
