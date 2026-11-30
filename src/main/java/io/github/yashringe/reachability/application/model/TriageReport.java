package io.github.yashringe.reachability.application.model;

import io.github.yashringe.reachability.domain.model.Finding;
import io.github.yashringe.reachability.domain.model.FixRecommendation;
import io.github.yashringe.reachability.domain.model.Verdict;

import java.time.Instant;
import java.util.List;
import java.util.Objects;

/**
 * Everything a report format needs.
 *
 * @param findings sorted: reachable first, then by severity
 */
public record TriageReport(
        String application,
        Instant generatedAt,
        List<Finding> findings,
        List<FixRecommendation> fixPlan,
        Statistics statistics,
        List<String> warnings,
        String symbolAdvisor) {

    public TriageReport {
        Objects.requireNonNull(application, "application");
        Objects.requireNonNull(generatedAt, "generatedAt");
        Objects.requireNonNull(statistics, "statistics");
        findings = List.copyOf(findings);
        fixPlan = List.copyOf(fixPlan);
        warnings = List.copyOf(warnings);
    }

    /**
     * @param analysisComplete false if the call graph was cut off or some classes could not be read
     */
    public record Statistics(int dependencies, int vulnerableDependencies, int advisories, int jarsAnalysed,
                             int jarsMissing, int applicationClasses, int methodsVisited, boolean analysisComplete,
                             int modelCalls) {
    }

    public long count(Verdict verdict) {
        return findings.stream().filter(f -> f.verdict() == verdict).count();
    }
}
