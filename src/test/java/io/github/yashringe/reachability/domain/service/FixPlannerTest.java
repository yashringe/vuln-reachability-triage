package io.github.yashringe.reachability.domain.service;

import io.github.yashringe.reachability.domain.model.Advisory;
import io.github.yashringe.reachability.domain.model.Coordinates;
import io.github.yashringe.reachability.domain.model.Dependency;
import io.github.yashringe.reachability.domain.model.FixRecommendation;
import io.github.yashringe.reachability.domain.model.Severity;
import io.github.yashringe.reachability.domain.model.Verdict;
import io.github.yashringe.reachability.domain.model.VersionRange;
import org.junit.jupiter.api.Test;

import java.util.List;

import static io.github.yashringe.reachability.testing.Data.advisory;
import static io.github.yashringe.reachability.testing.Data.dependency;
import static io.github.yashringe.reachability.testing.Data.finding;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FixPlannerTest {

    static final Dependency LOG4J = dependency("org.apache.logging.log4j:log4j-core:2.14.1", true);

    @Test
    void oneUpgradeThatFixesEveryAdvisory() {
        List<FixRecommendation> plan = FixPlanner.plan(List.of(
                finding(LOG4J, advisory("GHSA-a", "org.apache.logging.log4j:log4j-core", Severity.CRITICAL, 10.0, "2.13.0", "2.15.0"), Verdict.REACHABLE),
                finding(LOG4J, advisory("GHSA-b", "org.apache.logging.log4j:log4j-core", Severity.MEDIUM, 6.6, "2.13.0", "2.17.1"), Verdict.UNKNOWN),
                finding(LOG4J, advisory("GHSA-c", "org.apache.logging.log4j:log4j-core", Severity.CRITICAL, 9.0, "2.13.0", "2.16.0"), Verdict.UNKNOWN)));
        assertEquals(1, plan.size());
        FixRecommendation r = plan.getFirst();
        assertEquals("2.17.1", r.targetVersion());
        assertEquals(Verdict.REACHABLE, r.mostUrgent());
        assertEquals(Severity.CRITICAL, r.highestSeverity());
        assertEquals("Upgrade org.apache.logging.log4j:log4j-core from 2.14.1 to 2.17.1.", r.instruction());
    }

    @Test
    void transitiveDependenciesArePinned() {
        Dependency yaml = dependency("org.yaml:snakeyaml:1.33", false);
        FixRecommendation r = FixPlanner.plan(List.of(finding(yaml,
                advisory("GHSA-y", "org.yaml:snakeyaml", Severity.HIGH, 8.3, "0", "2.0"), Verdict.NOT_REACHABLE))).getFirst();
        assertTrue(r.instruction().startsWith("Pin org.yaml:snakeyaml to 2.0 in <dependencyManagement>"), r.instruction());

        Dependency viaStarter = new Dependency(new Coordinates("org.yaml", "snakeyaml", "1.33"), false,
                List.of(new Coordinates("org.springframework.boot", "spring-boot-starter", "3.1.0")));
        String instruction = FixPlanner.plan(List.of(finding(viaStarter,
                advisory("GHSA-y", "org.yaml:snakeyaml", Severity.HIGH, 8.3, "0", "2.0"), Verdict.UNKNOWN))).getFirst()
                .instruction();
        assertTrue(instruction.contains("via org.springframework.boot:spring-boot-starter:3.1.0), or upgrade "
                + "org.springframework.boot:spring-boot-starter to a release that brings 2.0 or later."), instruction);
    }

    @Test
    void noTargetWhenAnAdvisoryHasNoFixOrTheBiggestFixIsStillAffected() {
        Dependency d = dependency("g:a:1.0", true);
        Advisory unfixed = new Advisory("GHSA-u", List.of(), "", "", Severity.HIGH, null, "g:a",
                List.of(new VersionRange("0", null, null)), List.of(), List.of());
        assertNull(FixPlanner.plan(List.of(finding(d, unfixed, Verdict.UNKNOWN))).getFirst().targetVersion());

        Advisory fixedIn2 = advisory("GHSA-f", "g:a", Severity.LOW, 3.0, "0", "2.0");
        Advisory affects2x = advisory("GHSA-g", "g:a", Severity.LOW, 3.0, "0.9", "1.5");
        Advisory alsoAffects2 = new Advisory("GHSA-h", List.of(), "", "", Severity.LOW, null, "g:a",
                List.of(new VersionRange("0.5", "1.2", null), new VersionRange("2.0", "2.1", null)), List.of(), List.of());
        FixRecommendation r = FixPlanner.plan(List.of(finding(d, fixedIn2, Verdict.UNKNOWN),
                finding(d, affects2x, Verdict.UNKNOWN), finding(d, alsoAffects2, Verdict.UNKNOWN))).getFirst();
        assertNull(r.targetVersion(), "2.0 is the largest fix but still affected by GHSA-h");
        assertTrue(r.instruction().startsWith("No single release fixes all advisories"));
    }

    @Test
    void sortedByUrgencyThenSeverity() {
        List<FixRecommendation> plan = FixPlanner.plan(List.of(
                finding(dependency("g:low:1", true), advisory("GHSA-1", "g:low", Severity.LOW, 2.0, "0", "2"), Verdict.UNKNOWN),
                finding(dependency("g:crit:1", true), advisory("GHSA-2", "g:crit", Severity.CRITICAL, 9.8, "0", "2"), Verdict.UNKNOWN),
                finding(dependency("g:reach:1", true), advisory("GHSA-3", "g:reach", Severity.MEDIUM, 5.0, "0", "2"), Verdict.REACHABLE)));
        assertEquals(List.of("reach", "crit", "low"),
                plan.stream().map(r -> r.dependency().coordinates().artifactId()).toList());
    }
}
