package io.github.yashringe.reachability.domain.service;

import io.github.yashringe.reachability.domain.model.Finding;
import io.github.yashringe.reachability.domain.model.Severity;
import io.github.yashringe.reachability.domain.model.Verdict;

import java.util.List;
import java.util.Locale;

/**
 * When the build should fail. The default fails on reachable findings of any severity; teams
 * that want to block everything that is not proven safe use {@code UNKNOWN}.
 */
public record FailurePolicy(FailOn failOn, Severity minimumSeverity) {

    public enum FailOn {
        NEVER, REACHABLE, UNKNOWN;

        public static FailOn parse(String text) {
            return switch (text.strip().toLowerCase(Locale.ROOT)) {
                case "never" -> NEVER;
                case "reachable" -> REACHABLE;
                case "unknown" -> UNKNOWN;
                default -> throw new IllegalArgumentException("--fail-on must be never, reachable or unknown");
            };
        }
    }

    public FailurePolicy {
        if (failOn == null || minimumSeverity == null) {
            throw new IllegalArgumentException("failOn and minimumSeverity are required");
        }
    }

    public boolean fails(Finding finding) {
        if (finding.accepted()) {
            return false; // a valid, unexpired acceptance; it is still shown in every report
        }
        // A finding without a known severity is not ignored by a severity threshold
        boolean severeEnough = finding.advisory().severity() == Severity.UNKNOWN
                || finding.advisory().severity().atLeast(minimumSeverity);
        return severeEnough && switch (failOn) {
            case NEVER -> false;
            case REACHABLE -> finding.verdict() == Verdict.REACHABLE;
            case UNKNOWN -> finding.verdict() != Verdict.NOT_REACHABLE;
        };
    }

    public List<Finding> failing(List<Finding> findings) {
        return findings.stream().filter(this::fails).toList();
    }
}
