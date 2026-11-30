package io.github.yashringe.reachability.application.port;

import io.github.yashringe.reachability.domain.model.Advisory;

import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Suggests vulnerable methods for an advisory that the catalog does not cover, usually with a
 * language model. Suggestions are untrusted: the application keeps only methods that exist in the
 * dependency, and a suggestion can never lead to NOT_REACHABLE.
 */
public interface SymbolAdvisor {

    record Suggestion(String className, String method) {
    }

    /**
     * @param candidates classes of the dependency mentioned by the advisory, with their method names
     */
    List<Suggestion> suggest(Advisory advisory, Map<String, Set<String>> candidates) throws AdvisorException;

    /** Writes a short explanation of a reachable finding for people. */
    String explain(ExplanationRequest request) throws AdvisorException;

    record ExplanationRequest(String advisoryId, String summary, String dependency, List<String> callPath) {
        public ExplanationRequest {
            callPath = List.copyOf(callPath);
        }
    }

    String name();

    class AdvisorException extends Exception {

        @java.io.Serial
        private static final long serialVersionUID = 1L;

        public AdvisorException(String message, Throwable cause) {
            super(message, cause);
        }
    }
}
