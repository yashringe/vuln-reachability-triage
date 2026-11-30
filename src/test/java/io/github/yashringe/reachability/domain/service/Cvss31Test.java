package io.github.yashringe.reachability.domain.service;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.OptionalDouble;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class Cvss31Test {

    @ParameterizedTest(name = "{0} = {1}")
    @CsvSource({
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H, 10.0",      // CVE-2021-44228
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/E:H, 10.0",  // temporal metrics are ignored
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H, 9.8",       // CVE-2022-42889
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H, 9.0",       // CVE-2021-45046
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:L, 8.3",       // CVE-2022-1471
            "CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:H/I:H/A:H, 6.6",       // CVE-2021-44832
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H, 5.9",       // CVE-2021-45105
            "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H, 7.8",
            "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N, 1.6",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N, 6.1",       // typical reflected XSS
            "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H, 9.8",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N, 0.0"
    })
    void computesBaseScores(String vector, double expected) {
        OptionalDouble score = Cvss31.baseScore(vector);
        assertTrue(score.isPresent(), vector);
        assertEquals(expected, score.getAsDouble(), 0.0001, vector);
    }

    @Test
    void rejectsIncompleteOrForeignVectors() {
        assertTrue(Cvss31.baseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H").isEmpty());
        assertTrue(Cvss31.baseScore("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").isEmpty());
        assertTrue(Cvss31.baseScore("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N").isEmpty());
        assertTrue(Cvss31.baseScore("AV:N/AC:L/Au:N/C:P/I:P/A:P").isEmpty());
        assertTrue(Cvss31.baseScore(null).isEmpty());
    }

    @Test
    void roundUpAvoidsFloatingPointArtifacts() {
        assertEquals(4.0, Cvss31.roundUp(4.000000001), 0.0);
        assertEquals(4.1, Cvss31.roundUp(4.02), 0.0);
        assertEquals(4.0, Cvss31.roundUp(4.0), 0.0);
    }
}
