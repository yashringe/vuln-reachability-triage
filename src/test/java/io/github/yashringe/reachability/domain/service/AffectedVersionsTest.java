package io.github.yashringe.reachability.domain.service;

import io.github.yashringe.reachability.domain.model.Advisory;
import io.github.yashringe.reachability.domain.model.Severity;
import io.github.yashringe.reachability.domain.model.VersionRange;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AffectedVersionsTest {

    /** Log4Shell (GHSA-jfh8-c2jp-5v3q): three maintenance lines with their own fixes. */
    static final Advisory LOG4SHELL = advisory(List.of(
            new VersionRange("2.13.0", "2.15.0", null),
            new VersionRange("2.0-beta9", "2.3.1", null),
            new VersionRange("2.4", "2.12.2", null)), List.of());

    @ParameterizedTest
    @CsvSource({
            "2.14.1, true", "2.13.0, true", "2.15.0, false", "2.17.1, false",
            "2.12.1, true", "2.12.2, false", "2.3, true", "2.3.1, false",
            "2.0-beta9, true", "2.0-beta8, false", "1.2.17, false"
    })
    void matchesRanges(String version, boolean affected) {
        assertEquals(affected, AffectedVersions.isAffected(LOG4SHELL, version), version);
    }

    @Test
    void smallestFixAboveTheCurrentVersion() {
        assertEquals(Optional.of("2.15.0"), AffectedVersions.smallestFixAbove(LOG4SHELL, "2.14.1"));
        assertEquals(Optional.of("2.12.2"), AffectedVersions.smallestFixAbove(LOG4SHELL, "2.11.0"));
        assertEquals(Optional.of("2.3.1"), AffectedVersions.smallestFixAbove(LOG4SHELL, "2.1"));
        assertEquals(Optional.empty(), AffectedVersions.smallestFixAbove(LOG4SHELL, "2.15.0"));
    }

    @Test
    void introducedZeroMeansFromTheBeginning() {
        Advisory snakeyaml = advisory(List.of(new VersionRange("0", "2.0", null)), List.of());
        assertTrue(AffectedVersions.isAffected(snakeyaml, "1.33"));
        assertTrue(AffectedVersions.isAffected(snakeyaml, "0.1"));
        assertFalse(AffectedVersions.isAffected(snakeyaml, "2.0"));
    }

    @Test
    void lastAffectedIsInclusive() {
        Advisory a = advisory(List.of(new VersionRange("1.0", null, "1.4")), List.of());
        assertTrue(AffectedVersions.isAffected(a, "1.4"));
        assertFalse(AffectedVersions.isAffected(a, "1.4.1"));
        assertEquals(Optional.empty(), AffectedVersions.smallestFixAbove(a, "1.2"));
    }

    @Test
    void openRangeHasNoFix() {
        Advisory a = advisory(List.of(new VersionRange("3.0", null, null)), List.of());
        assertTrue(AffectedVersions.isAffected(a, "99.0"));
        assertFalse(AffectedVersions.isAffected(a, "2.9"));
    }

    @Test
    void explicitlyListedVersionsCount() {
        Advisory a = advisory(List.of(), List.of("1.5.0", "not a version"));
        assertTrue(AffectedVersions.isAffected(a, "1.5"));
        assertFalse(AffectedVersions.isAffected(a, "1.6"));
    }

    static Advisory advisory(List<VersionRange> ranges, List<String> versions) {
        return new Advisory("GHSA-test", List.of("CVE-2099-0001"), "summary", "details", Severity.HIGH, 8.0,
                "g:a", ranges, versions, List.of());
    }
}
