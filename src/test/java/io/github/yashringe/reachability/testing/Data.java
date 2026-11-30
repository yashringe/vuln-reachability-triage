package io.github.yashringe.reachability.testing;

import io.github.yashringe.reachability.domain.model.Advisory;
import io.github.yashringe.reachability.domain.model.Coordinates;
import io.github.yashringe.reachability.domain.model.Dependency;
import io.github.yashringe.reachability.domain.model.Finding;
import io.github.yashringe.reachability.domain.model.MethodRef;
import io.github.yashringe.reachability.domain.model.Severity;
import io.github.yashringe.reachability.domain.model.Verdict;
import io.github.yashringe.reachability.domain.model.VersionRange;

import java.util.List;

/** Small builders for test data. */
public final class Data {

    private Data() {
    }

    public static Dependency dependency(String gav, boolean direct) {
        String[] p = gav.split(":");
        return new Dependency(new Coordinates(p[0], p[1], p[2]), direct);
    }

    public static Advisory advisory(String id, String packageName, Severity severity, Double score, String introduced,
                                    String fixed) {
        return new Advisory(id, List.of("CVE-" + Math.abs(id.hashCode() % 10_000) + "-0001"), "Summary of " + id,
                "Details", severity, score, packageName, List.of(new VersionRange(introduced, fixed, null)),
                List.of(), List.of("https://example.org/" + id));
    }

    public static Finding finding(Dependency dependency, Advisory advisory, Verdict verdict) {
        List<MethodRef> path = verdict == Verdict.REACHABLE
                ? List.of(new MethodRef("app/Main", "main", "([Ljava/lang/String;)V"), new MethodRef("lib/X", "y", "()V"))
                : List.of();
        return new Finding(dependency, advisory, verdict, List.of(), path, "reason", "", null,
                advisory.ranges().isEmpty() ? null : advisory.ranges().getFirst().fixed());
    }
}
