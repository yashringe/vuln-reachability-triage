package io.github.yashringe.reachability.domain.model;

import java.util.List;
import java.util.Objects;

/**
 * Result for one advisory affecting one dependency.
 *
 * @param path        call path from an application method to the vulnerable method (REACHABLE only)
 * @param reason      why this verdict was given, one sentence written by the rules
 * @param catalogNote reviewed note about the vulnerability, if the catalog has one
 * @param explanation optional explanation written by a language model, null otherwise
 * @param fixVersion  smallest version above the current one that fixes this advisory, if known
 * @param acceptance  an accepted risk that applies today, or null
 */
public record Finding(
        Dependency dependency,
        Advisory advisory,
        Verdict verdict,
        List<VulnerableSymbol> symbols,
        List<MethodRef> path,
        String reason,
        String catalogNote,
        String explanation,
        String fixVersion,
        AcceptedRisk acceptance) {

    public Finding {
        Objects.requireNonNull(dependency, "dependency");
        Objects.requireNonNull(advisory, "advisory");
        Objects.requireNonNull(verdict, "verdict");
        Objects.requireNonNull(reason, "reason");
        symbols = symbols == null ? List.of() : List.copyOf(symbols);
        path = path == null ? List.of() : List.copyOf(path);
        catalogNote = catalogNote == null ? "" : catalogNote;
        if (verdict == Verdict.REACHABLE && path.isEmpty()) {
            throw new IllegalArgumentException("A reachable finding needs the call path as evidence");
        }
        if (verdict != Verdict.REACHABLE && !path.isEmpty()) {
            throw new IllegalArgumentException("Only a reachable finding has a call path");
        }
    }

    /** A finding nobody has accepted yet. */
    public Finding(Dependency dependency, Advisory advisory, Verdict verdict, List<VulnerableSymbol> symbols,
                   List<MethodRef> path, String reason, String catalogNote, String explanation, String fixVersion) {
        this(dependency, advisory, verdict, symbols, path, reason, catalogNote, explanation, fixVersion, null);
    }

    public Finding withExplanation(String text) {
        return new Finding(dependency, advisory, verdict, symbols, path, reason, catalogNote, text, fixVersion,
                acceptance);
    }

    public Finding withAcceptance(AcceptedRisk risk) {
        return new Finding(dependency, advisory, verdict, symbols, path, reason, catalogNote, explanation, fixVersion,
                risk);
    }

    public boolean accepted() {
        return acceptance != null;
    }

    /** True if any of the symbols came from a model suggestion. */
    public boolean usesModelSymbols() {
        return symbols.stream().anyMatch(s -> s.source() == VulnerableSymbol.Source.MODEL);
    }
}
