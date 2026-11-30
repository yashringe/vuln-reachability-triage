package io.github.yashringe.reachability.adapter.out.osv;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.yashringe.reachability.domain.model.Advisory;
import io.github.yashringe.reachability.domain.model.Severity;
import io.github.yashringe.reachability.domain.model.VersionRange;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class OsvJsonTest {

    static final ObjectMapper MAPPER = new ObjectMapper();

    /** Trimmed copy of the public OSV record for Log4Shell. */
    static final String LOG4SHELL = """
            {"id": "GHSA-jfh8-c2jp-5v3q", "aliases": ["CVE-2021-44228"],
             "summary": "Remote code injection in Log4j",
             "details": "Logging untrusted data with the affected versions of Log4j may result in RCE.",
             "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/E:H"}],
             "database_specific": {"severity": "CRITICAL"},
             "affected": [
               {"package": {"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.13.0"}, {"fixed": "2.15.0"}]},
                           {"type": "ECOSYSTEM", "events": [{"introduced": "2.0-beta9"}, {"fixed": "2.3.1"}]},
                           {"type": "ECOSYSTEM", "events": [{"introduced": "2.4"}, {"fixed": "2.12.2"}]}]},
               {"package": {"ecosystem": "Maven", "name": "org.ops4j.pax.logging:pax-logging-log4j2"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.8.0"}, {"fixed": "1.9.2"}]}]}],
             "references": [{"type": "ADVISORY", "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"},
                            {"type": "WEB", "url": "http://insecure.example.org/"}]}""";

    @Test
    void mapsTheRangesOfOnePackage() throws Exception {
        Advisory a = OsvJson.toAdvisory(MAPPER.readTree(LOG4SHELL), "org.apache.logging.log4j:log4j-core");
        assertEquals("CVE-2021-44228", a.displayId());
        assertEquals(Severity.CRITICAL, a.severity());
        assertEquals(10.0, a.score(), 0.0);
        assertEquals(List.of(new VersionRange("2.13.0", "2.15.0", null), new VersionRange("2.0-beta9", "2.3.1", null),
                new VersionRange("2.4", "2.12.2", null)), a.ranges());
        assertEquals(List.of("https://nvd.nist.gov/vuln/detail/CVE-2021-44228"), a.references(), "https only");
        assertEquals(List.of("org.apache.logging.log4j:log4j-core", "org.ops4j.pax.logging:pax-logging-log4j2"),
                OsvJson.mavenPackages(MAPPER.readTree(LOG4SHELL)));
    }

    @Test
    void handlesLastAffectedOpenRangesAndRepeatedIntroduced() throws Exception {
        JsonNode vuln = MAPPER.readTree("""
                {"id": "GHSA-x", "affected": [{"package": {"ecosystem": "Maven", "name": "g:a"},
                  "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"last_affected": "1.4"},
                     {"introduced": "2.0"}, {"introduced": "2.5"}]},
                     {"type": "GIT", "events": [{"introduced": "abc"}]}],
                  "versions": ["1.0", "1.1"]}],
                 "database_specific": {"severity": "MODERATE"}}""");
        Advisory a = OsvJson.toAdvisory(vuln, "g:a");
        assertEquals(List.of(new VersionRange("1.0", null, "1.4"), new VersionRange("2.0", null, null),
                new VersionRange("2.5", null, null)), a.ranges());
        assertEquals(List.of("1.0", "1.1"), a.versions());
        assertEquals(Severity.MEDIUM, a.severity(), "falls back to the GitHub rating without a CVSS v3 vector");
        assertNull(a.score());
    }

    @Test
    void rejectsRecordsWithoutAUsableId() throws Exception {
        assertThrows(IllegalArgumentException.class, () -> OsvJson.toAdvisory(MAPPER.readTree("{\"id\": \"../x\"}"), "g:a"));
        assertTrue(OsvJson.isWithdrawn(MAPPER.readTree("{\"id\": \"GHSA-x\", \"withdrawn\": \"2024-01-01T00:00:00Z\"}")));
    }
}
