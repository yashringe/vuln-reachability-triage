package io.github.yashringe.reachability.domain.service;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MavenVersionTest {

    @ParameterizedTest
    @CsvSource({
            "1.9, 1.10, -1",          // numeric, not lexical
            "2.9.1, 2.10, -1",
            "1.0, 1.0.0, 0",           // trailing zeros do not matter
            "1, 1.0.0.0, 0",
            "1.0, 1.0-final, 0",
            "1.0.RELEASE, 1.0, 0",
            "2.0-beta9, 2.0-rc1, -1",
            "2.0-alpha1, 2.0-beta1, -1",
            "2.0-rc1, 2.0, -1",        // pre-releases come before the release
            "2.0-SNAPSHOT, 2.0, -1",
            "2.0-rc1, 2.0-SNAPSHOT, -1",
            "2.0, 2.0.1, -1",
            "2.0, 2.0-sp1, -1",        // service packs come after
            "1.0-m2, 1.0-rc1, -1",
            "2.0a1, 2.0-alpha-1, 0",   // digit/letter transitions are separators
            "2.17.1, 2.17.0, 1",
            "1.33, 2.0, -1",
            "1.0-foo, 1.0-sp, 1",      // unknown qualifiers sort after known ones
            "1.0-abc, 1.0-xyz, -1",
            "1.0.1, 1.0-rc1, 1",
            "10000000000000000000.1, 10000000000000000000.2, -1"  // beyond long
    })
    void ordersLikeMaven(String a, String b, int expected) {
        assertEquals(expected, Integer.signum(MavenVersion.parse(a).compareTo(MavenVersion.parse(b))), a + " vs " + b);
        assertEquals(-expected, Integer.signum(MavenVersion.parse(b).compareTo(MavenVersion.parse(a))), b + " vs " + a);
    }

    @Test
    void equalVersionsHaveEqualHashCodes() {
        assertEquals(MavenVersion.parse("1.0.0"), MavenVersion.parse("1"));
        assertEquals(MavenVersion.parse("1.0.0").hashCode(), MavenVersion.parse("1").hashCode());
        assertEquals("1.0.0", MavenVersion.parse(" 1.0.0 ").toString());
    }

    @Test
    void isCaseInsensitive() {
        assertEquals(0, MavenVersion.parse("1.0-RC1").compareTo(MavenVersion.parse("1.0-rc1")));
        assertTrue(MavenVersion.parse("1.0-Beta").isBefore(MavenVersion.parse("1.0")));
    }

    @Test
    void rejectsEmptyVersions() {
        assertThrows(IllegalArgumentException.class, () -> MavenVersion.parse(" "));
        assertThrows(IllegalArgumentException.class, () -> MavenVersion.parse(null));
    }
}
