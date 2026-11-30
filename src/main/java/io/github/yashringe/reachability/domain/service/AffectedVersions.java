package io.github.yashringe.reachability.domain.service;

import io.github.yashringe.reachability.domain.model.Advisory;
import io.github.yashringe.reachability.domain.model.VersionRange;

import java.util.Comparator;
import java.util.Optional;

/** Decides whether a version is affected and which version fixes it. */
public final class AffectedVersions {

    private AffectedVersions() {
    }

    public static boolean isAffected(Advisory advisory, String version) {
        MavenVersion v = MavenVersion.parse(version);
        if (advisory.versions().stream().anyMatch(listed -> safeEquals(listed, v))) {
            return true;
        }
        for (VersionRange range : advisory.ranges()) {
            boolean afterStart = range.introduced() == null || "0".equals(range.introduced())
                    || !v.isBefore(MavenVersion.parse(range.introduced()));
            boolean beforeEnd;
            if (range.fixed() != null) {
                beforeEnd = v.isBefore(MavenVersion.parse(range.fixed()));
            } else if (range.lastAffected() != null) {
                beforeEnd = !MavenVersion.parse(range.lastAffected()).isBefore(v);
            } else {
                beforeEnd = true; // no fix published yet
            }
            if (afterStart && beforeEnd) {
                return true;
            }
        }
        return false;
    }

    /**
     * The smallest fixed version above {@code version}. Several ranges usually mean several
     * maintenance lines (Log4Shell: 2.3.1, 2.12.2, 2.15.0); only fixes newer than the current
     * version are an upgrade.
     */
    public static Optional<String> smallestFixAbove(Advisory advisory, String version) {
        MavenVersion current = MavenVersion.parse(version);
        return advisory.ranges().stream()
                .map(VersionRange::fixed)
                .filter(fixed -> fixed != null && current.isBefore(MavenVersion.parse(fixed)))
                .min(Comparator.comparing(MavenVersion::parse));
    }

    private static boolean safeEquals(String listed, MavenVersion version) {
        try {
            return MavenVersion.parse(listed).equals(version);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }
}
