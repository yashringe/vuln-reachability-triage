package io.github.yashringe.reachability.domain.service;

import io.github.yashringe.reachability.domain.model.Verdict;
import io.github.yashringe.reachability.domain.model.VulnerableSymbol;
import io.github.yashringe.reachability.domain.service.TriagePolicy.Evidence;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

class TriagePolicyTest {

    static final List<VulnerableSymbol> CATALOG =
            List.of(new VulnerableSymbol("a.B", "c", VulnerableSymbol.Source.CATALOG));
    static final List<VulnerableSymbol> MODEL = List.of(new VulnerableSymbol("a.B", "c", VulnerableSymbol.Source.MODEL));

    @Test
    void aPathIsReachableWhoeverNamedTheMethod() {
        assertEquals(Verdict.REACHABLE, verdict(new Evidence(MODEL, true, true, true, false, false)));
        assertEquals(Verdict.REACHABLE, verdict(new Evidence(CATALOG, true, true, true, true, true)));
    }

    @Test
    void notReachableNeedsReviewedVerifiedSymbolsAndACompleteSoundAnalysis() {
        assertEquals(Verdict.NOT_REACHABLE, verdict(new Evidence(CATALOG, true, true, false, true, true)));
    }

    @Test
    void everyMissingPieceOfEvidenceMeansUnknown() {
        assertEquals(Verdict.UNKNOWN, verdict(new Evidence(CATALOG, false, true, false, true, true)), "no jar");
        assertEquals(Verdict.UNKNOWN, verdict(new Evidence(List.of(), true, true, false, true, true)), "no symbols");
        assertEquals(Verdict.UNKNOWN, verdict(new Evidence(CATALOG, true, false, false, true, true)), "not verified");
        assertEquals(Verdict.UNKNOWN, verdict(new Evidence(CATALOG, true, true, false, false, true)), "incomplete");
        assertEquals(Verdict.UNKNOWN, verdict(new Evidence(CATALOG, true, true, false, true, false)), "not sound");
    }

    @Test
    void modelSymbolsCanNeverDismissAFinding() {
        assertEquals(Verdict.UNKNOWN, verdict(new Evidence(MODEL, true, true, false, true, true)));
        List<VulnerableSymbol> mixed = List.of(CATALOG.getFirst(), new VulnerableSymbol("a.D", "e", VulnerableSymbol.Source.MODEL));
        assertEquals(Verdict.UNKNOWN, verdict(new Evidence(mixed, true, true, false, true, true)));
    }

    private static Verdict verdict(Evidence evidence) {
        return TriagePolicy.decide(evidence).verdict();
    }
}
