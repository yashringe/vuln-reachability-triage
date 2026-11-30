package io.github.yashringe.reachability.domain.service;

import io.github.yashringe.reachability.domain.model.Advisory;
import io.github.yashringe.reachability.domain.model.Coordinates;
import io.github.yashringe.reachability.domain.model.Finding;
import io.github.yashringe.reachability.domain.model.FixRecommendation;
import io.github.yashringe.reachability.domain.model.Severity;
import io.github.yashringe.reachability.domain.model.Verdict;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/** Turns findings into one upgrade per dependency. */
public final class FixPlanner {

    private FixPlanner() {
    }

    public static List<FixRecommendation> plan(List<Finding> findings) {
        Map<Coordinates, List<Finding>> byDependency = new LinkedHashMap<>();
        for (Finding f : findings) {
            byDependency.computeIfAbsent(f.dependency().coordinates(), k -> new ArrayList<>()).add(f);
        }
        List<FixRecommendation> plan = new ArrayList<>();
        for (List<Finding> group : byDependency.values()) {
            plan.add(recommend(group));
        }
        plan.sort(Comparator.comparing(FixRecommendation::mostUrgent)
                .thenComparing(FixRecommendation::highestSeverity, Comparator.reverseOrder())
                .thenComparing(r -> r.dependency().coordinates().display()));
        return List.copyOf(plan);
    }

    private static FixRecommendation recommend(List<Finding> group) {
        Finding first = group.getFirst();
        String current = first.dependency().coordinates().version();
        List<Advisory> advisories = group.stream().map(Finding::advisory).toList();
        Optional<MavenVersion> target = Optional.empty();
        boolean everyAdvisoryHasFix = true;
        for (Advisory advisory : advisories) {
            Optional<String> fix = AffectedVersions.smallestFixAbove(advisory, current);
            if (fix.isEmpty()) {
                everyAdvisoryHasFix = false;
                continue;
            }
            MavenVersion candidate = MavenVersion.parse(fix.get());
            if (target.isEmpty() || target.get().isBefore(candidate)) {
                target = Optional.of(candidate);
            }
        }
        String targetVersion = null;
        if (everyAdvisoryHasFix && target.isPresent()) {
            String version = target.get().toString();
            // The largest of the individual fixes is only a valid target if it is not itself affected
            boolean fixesAll = advisories.stream().noneMatch(a -> AffectedVersions.isAffected(a, version));
            targetVersion = fixesAll ? version : null;
        }
        Verdict mostUrgent = group.stream().map(Finding::verdict).min(Comparator.naturalOrder()).orElseThrow();
        Severity highest = advisories.stream().map(Advisory::severity).max(Comparator.naturalOrder()).orElseThrow();
        List<String> ids = advisories.stream().map(Advisory::displayId).distinct().toList();
        return new FixRecommendation(first.dependency(), targetVersion, ids, mostUrgent, highest);
    }
}
