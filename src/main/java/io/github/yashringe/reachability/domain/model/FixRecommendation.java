package io.github.yashringe.reachability.domain.model;

import java.util.List;

/**
 * What to change for one dependency.
 *
 * @param targetVersion  smallest version that is not affected by any of the advisories, or null if
 *                       no single published fix covers all of them
 * @param advisoryIds    the advisories this change resolves
 * @param mostUrgent     the most urgent verdict among them (REACHABLE before UNKNOWN before NOT_REACHABLE)
 */
public record FixRecommendation(Dependency dependency, String targetVersion, List<String> advisoryIds,
                                Verdict mostUrgent, Severity highestSeverity) {

    public FixRecommendation {
        advisoryIds = List.copyOf(advisoryIds);
    }

    public String instruction() {
        Coordinates c = dependency.coordinates();
        if (targetVersion == null) {
            return "No single release fixes all advisories for " + c.packageName() + "; check the advisories.";
        }
        if (dependency.direct()) {
            return "Upgrade " + c.packageName() + " from " + c.version() + " to " + targetVersion + ".";
        }
        String pin = "Pin " + c.packageName() + " to " + targetVersion + " in <dependencyManagement> "
                + "(it comes in transitively at " + c.version();
        return dependency.declaredAs()
                .map(parent -> pin + " via " + parent.display() + "), or upgrade " + parent.packageName()
                        + " to a release that brings " + targetVersion + " or later.")
                .orElse(pin + ").");
    }
}
