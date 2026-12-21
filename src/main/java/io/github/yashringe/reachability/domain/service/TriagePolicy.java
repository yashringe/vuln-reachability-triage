package io.github.yashringe.reachability.domain.service;

import io.github.yashringe.reachability.domain.model.Verdict;
import io.github.yashringe.reachability.domain.model.VulnerableSymbol;

import java.util.List;

/**
 * The verdict rules. Being wrong in the "not reachable" direction hides a real risk, so that
 * verdict needs the strongest evidence:
 * <ul>
 *   <li>a call path to any vulnerable method → REACHABLE, whoever named the method;</li>
 *   <li>no path, every symbol comes from the reviewed catalog and exists in the dependency, the
 *       analysis finished, and the vulnerability cannot be triggered without a call →
 *       NOT_REACHABLE;</li>
 *   <li>everything else → UNKNOWN. In particular, symbols suggested by a language model can make
 *       a finding more serious but never dismiss it.</li>
 * </ul>
 */
public final class TriagePolicy {

    /**
     * What is known about one advisory in one dependency.
     *
     * @param dependencyAnalysed the dependency's jar was found and read
     * @param symbolsVerified    every symbol exists in the dependency's jar
     * @param analysisComplete   the call graph was explored completely, all classes could be read and no
     *                           explored code calls into a jar that is missing
     * @param callGraphSound     the catalog says the vulnerability needs an ordinary call
     */
    public record Evidence(List<VulnerableSymbol> symbols, boolean dependencyAnalysed, boolean symbolsVerified,
                           boolean pathFound, boolean analysisComplete, boolean callGraphSound) {

        public Evidence {
            symbols = List.copyOf(symbols);
        }
    }

    public record Decision(Verdict verdict, String reason) {
    }

    private TriagePolicy() {
    }

    public static Decision decide(Evidence e) {
        if (e.pathFound()) {
            return new Decision(Verdict.REACHABLE, "Application code can reach a vulnerable method.");
        }
        if (!e.dependencyAnalysed()) {
            return new Decision(Verdict.UNKNOWN, "The dependency's jar was not found, so its code was not analysed.");
        }
        if (e.symbols().isEmpty()) {
            return new Decision(Verdict.UNKNOWN, "It is not known which methods this vulnerability needs.");
        }
        if (!e.symbolsVerified()) {
            return new Decision(Verdict.UNKNOWN, "The vulnerable methods were not found in this version's code.");
        }
        if (!e.analysisComplete()) {
            return new Decision(Verdict.UNKNOWN,
                    "The call graph is incomplete (see the warnings), so a missing path proves nothing.");
        }
        boolean allReviewed = e.symbols().stream().allMatch(s -> s.source() == VulnerableSymbol.Source.CATALOG);
        if (!allReviewed) {
            return new Decision(Verdict.UNKNOWN,
                    "No path to the methods suggested by the model, but a suggestion is not proof.");
        }
        if (!e.callGraphSound()) {
            return new Decision(Verdict.UNKNOWN, "This vulnerability can be triggered without a direct call "
                    + "(for example through configuration or reflection).");
        }
        return new Decision(Verdict.NOT_REACHABLE, "No call path from application code to the vulnerable methods.");
    }
}
