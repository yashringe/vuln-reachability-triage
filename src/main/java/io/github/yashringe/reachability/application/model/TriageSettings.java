package io.github.yashringe.reachability.application.model;

/**
 * @param maxMethods         call graph exploration limit; findings become UNKNOWN when it is hit
 * @param suggestSymbols     ask the symbol advisor (a model) about advisories the catalog does not cover
 * @param explainReachable   ask the symbol advisor to explain reachable findings
 * @param maxModelCalls      upper bound on model calls per run, to keep cost predictable
 */
public record TriageSettings(int maxMethods, boolean suggestSymbols, boolean explainReachable, int maxModelCalls) {

    public static final int DEFAULT_MAX_METHODS = 500_000;

    public TriageSettings {
        if (maxMethods < 1_000 || maxMethods > 20_000_000) {
            throw new IllegalArgumentException("maxMethods must be between 1000 and 20000000");
        }
        if (maxModelCalls < 0 || maxModelCalls > 500) {
            throw new IllegalArgumentException("maxModelCalls must be between 0 and 500");
        }
    }

    public static TriageSettings defaults() {
        return new TriageSettings(DEFAULT_MAX_METHODS, false, false, 0);
    }
}
