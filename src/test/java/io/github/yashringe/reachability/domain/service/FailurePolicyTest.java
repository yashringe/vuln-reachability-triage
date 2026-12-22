package io.github.yashringe.reachability.domain.service;

import io.github.yashringe.reachability.domain.model.Dependency;
import io.github.yashringe.reachability.domain.model.Finding;
import io.github.yashringe.reachability.domain.model.Severity;
import io.github.yashringe.reachability.domain.model.Verdict;
import io.github.yashringe.reachability.domain.service.FailurePolicy.FailOn;
import org.junit.jupiter.api.Test;

import java.util.List;

import static io.github.yashringe.reachability.testing.Data.advisory;
import static io.github.yashringe.reachability.testing.Data.dependency;
import static io.github.yashringe.reachability.testing.Data.finding;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FailurePolicyTest {

    static final Dependency D = dependency("g:a:1", true);

    static Finding f(Verdict verdict, Severity severity) {
        return finding(D, advisory("GHSA-" + verdict + severity, "g:a", severity, null, "0", "2"), verdict);
    }

    @Test
    void defaultFailsOnReachableOnly() {
        FailurePolicy policy = new FailurePolicy(FailOn.REACHABLE, Severity.LOW);
        assertTrue(policy.fails(f(Verdict.REACHABLE, Severity.LOW)));
        assertFalse(policy.fails(f(Verdict.UNKNOWN, Severity.CRITICAL)));
        assertFalse(policy.fails(f(Verdict.NOT_REACHABLE, Severity.CRITICAL)));
    }

    @Test
    void unknownFailsOnEverythingNotProvenSafe() {
        FailurePolicy policy = new FailurePolicy(FailOn.UNKNOWN, Severity.LOW);
        assertTrue(policy.fails(f(Verdict.UNKNOWN, Severity.LOW)));
        assertTrue(policy.fails(f(Verdict.REACHABLE, Severity.LOW)));
        assertFalse(policy.fails(f(Verdict.NOT_REACHABLE, Severity.CRITICAL)));
    }

    @Test
    void severityThresholdKeepsUnratedFindings() {
        FailurePolicy policy = new FailurePolicy(FailOn.REACHABLE, Severity.HIGH);
        assertFalse(policy.fails(f(Verdict.REACHABLE, Severity.MEDIUM)));
        assertTrue(policy.fails(f(Verdict.REACHABLE, Severity.HIGH)));
        assertTrue(policy.fails(f(Verdict.REACHABLE, Severity.UNKNOWN)), "unrated is not silently ignored");
        assertEquals(1, policy.failing(List.of(f(Verdict.REACHABLE, Severity.CRITICAL), f(Verdict.UNKNOWN, Severity.CRITICAL))).size());
    }

    @Test
    void acceptedFindingsDoNotFailTheBuild() {
        Finding reachable = f(Verdict.REACHABLE, Severity.CRITICAL).withAcceptance(new io.github.yashringe.reachability
                .domain.model.AcceptedRisk(f(Verdict.REACHABLE, Severity.CRITICAL).advisory().id(), null, "r", null,
                java.time.LocalDate.of(2027, 1, 1)));
        assertFalse(new FailurePolicy(FailOn.UNKNOWN, Severity.LOW).fails(reachable));
    }

    @Test
    void neverNeverFails() {
        assertFalse(new FailurePolicy(FailOn.NEVER, Severity.LOW).fails(f(Verdict.REACHABLE, Severity.CRITICAL)));
    }

    @Test
    void parsesNames() {
        assertEquals(FailOn.UNKNOWN, FailOn.parse(" Unknown "));
        assertThrows(IllegalArgumentException.class, () -> FailOn.parse("reachble"));
        assertThrows(IllegalArgumentException.class, () -> new FailurePolicy(null, Severity.LOW));
    }
}
