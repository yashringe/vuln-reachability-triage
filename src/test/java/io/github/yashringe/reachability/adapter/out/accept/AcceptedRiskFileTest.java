package io.github.yashringe.reachability.adapter.out.accept;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.yashringe.reachability.application.port.InputException;
import io.github.yashringe.reachability.domain.model.AcceptedRisk;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AcceptedRiskFileTest {

    static final ObjectMapper MAPPER = new ObjectMapper();

    @TempDir
    Path temp;

    @Test
    void readsEntries() throws Exception {
        Path file = Files.writeString(temp.resolve("accepted.json"), """
                {"version": 1, "accepted": [
                  {"id": "CVE-2022-1471", "package": "org.yaml:snakeyaml", "expires": "2027-03-31",
                   "reason": "Only parses YAML from our own config repository", "reference": "EXC-2026-014"},
                  {"id": "GHSA-599f-7c49-w659", "expires": "2026-12-31", "reason": "Interpolation is never used"}]}""");
        List<AcceptedRisk> risks = AcceptedRiskFile.load(MAPPER, file);
        assertEquals(2, risks.size());
        assertEquals(new AcceptedRisk("CVE-2022-1471", "org.yaml:snakeyaml",
                "Only parses YAML from our own config repository", "EXC-2026-014", LocalDate.of(2027, 3, 31)), risks.get(0));
        assertNull(risks.get(1).packageName());
        assertEquals("accepted until 2026-12-31: Interpolation is never used", risks.get(1).describe());
    }

    @Test
    void theExampleInTheDocsIsValid() throws Exception {
        assertEquals(1, AcceptedRiskFile.load(MAPPER, Path.of("docs/accepted-risks.example.json")).size());
    }

    @Test
    void rejectsEntriesThatCouldHideTheWrongFinding() throws Exception {
        invalid("{\"version\": 2, \"accepted\": []}", "expected");
        invalid(entry("\"id\": \"CVE-2022-1471\", \"reason\": \"r\""), "expires");
        invalid(entry("\"id\": \"CVE-2022-1471\", \"reason\": \"r\", \"expires\": \"31.03.2027\""), "expires");
        invalid(entry("\"id\": \"CVE-2022-1471\", \"expires\": \"2027-03-31\""), "reason");
        invalid(entry("\"id\": \"CVE-2022-1471\", \"reason\": \" \", \"expires\": \"2027-03-31\""), "reason");
        invalid(entry("\"id\": \"log4shell\", \"reason\": \"r\", \"expires\": \"2027-03-31\""), "CVE or GHSA");
        invalid(entry("\"id\": \"CVE-2022-1471\", \"package\": \"snakeyaml\", \"reason\": \"r\", \"expires\": \"2027-03-31\""),
                "groupId:artifactId");
        invalid(entry("\"id\": \"CVE-2022-1471\", \"reason\": \"r\", \"expires\": \"2027-03-31\", \"until\": \"x\""),
                "unknown field");
        assertThrows(InputException.class, () -> AcceptedRiskFile.load(MAPPER, temp.resolve("missing.json")));
    }

    private void invalid(String json, String expectedText) throws Exception {
        Path file = Files.writeString(temp.resolve("a" + System.nanoTime() + ".json"), json);
        InputException e = assertThrows(InputException.class, () -> AcceptedRiskFile.load(MAPPER, file), json);
        assertTrue(e.getMessage().contains(expectedText), e.getMessage());
    }

    private static String entry(String fields) {
        return "{\"version\": 1, \"accepted\": [{" + fields + "}]}";
    }
}
