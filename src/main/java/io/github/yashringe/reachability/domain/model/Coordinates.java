package io.github.yashringe.reachability.domain.model;

import java.util.Objects;
import java.util.regex.Pattern;

/** Maven coordinates of one artifact version. */
public record Coordinates(String groupId, String artifactId, String version) {

    private static final Pattern PART = Pattern.compile("[A-Za-z0-9_.\\-+]{1,200}");

    public Coordinates {
        for (String part : new String[] {groupId, artifactId, version}) {
            if (part == null || !PART.matcher(part).matches() || part.contains("..")) {
                throw new IllegalArgumentException("Invalid Maven coordinate part: " + part);
            }
        }
    }

    /** Package name as OSV expects it for the Maven ecosystem. */
    public String packageName() {
        return groupId + ":" + artifactId;
    }

    public String display() {
        return groupId + ":" + artifactId + ":" + version;
    }

    public boolean samePackage(Coordinates other) {
        return Objects.equals(groupId, other.groupId) && Objects.equals(artifactId, other.artifactId);
    }

    @Override
    public String toString() {
        return display();
    }
}
