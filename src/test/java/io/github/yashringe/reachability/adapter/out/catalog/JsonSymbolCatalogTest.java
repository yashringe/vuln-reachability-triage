package io.github.yashringe.reachability.adapter.out.catalog;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.yashringe.reachability.application.port.InputException;
import io.github.yashringe.reachability.domain.model.Advisory;
import io.github.yashringe.reachability.domain.model.CatalogEntry;
import io.github.yashringe.reachability.domain.model.Severity;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JsonSymbolCatalogTest {

    static final ObjectMapper MAPPER = new ObjectMapper();

    @TempDir
    Path temp;

    @Test
    void builtInCatalogCoversTheWellKnownCases() throws Exception {
        JsonSymbolCatalog catalog = JsonSymbolCatalog.load(MAPPER, List.of());
        assertEquals(10, catalog.size());
        CatalogEntry log4shell = catalog.find(advisory("GHSA-jfh8-c2jp-5v3q", "CVE-2021-44228",
                "org.apache.logging.log4j:log4j-core")).orElseThrow();
        assertTrue(log4shell.callGraphSound());
        assertEquals("org.apache.logging.log4j.core.lookup.JndiLookup", log4shell.symbols().getFirst().className());
        assertTrue(catalog.find(advisory("GHSA-x", "CVE-2021-44228", "org.ops4j.pax.logging:pax-logging-log4j2")).isEmpty(),
                "entries only apply to their own package");
        assertTrue(catalog.find(advisory("GHSA-7rjr-3q55-vv33", "CVE-2021-45046",
                "org.apache.logging.log4j:log4j-core")).isPresent());
        assertEquals("org.yaml.snakeyaml.constructor.Constructor$ConstructYamlObject", catalog.find(advisory(
                "GHSA-mjmj-j48q-9wg2", "CVE-2022-1471", "org.yaml:snakeyaml")).orElseThrow().symbols().getFirst().className());
        assertEquals(3, catalog.find(advisory("GHSA-599f-7c49-w659", "CVE-2022-42889",
                "org.apache.commons:commons-text")).orElseThrow().symbols().size());
    }

    @Test
    void log4jOneAndSnakeYamlParserEntries() throws Exception {
        JsonSymbolCatalog catalog = JsonSymbolCatalog.load(MAPPER, List.of());
        CatalogEntry socketServer = catalog.find(advisory("GHSA-x", "CVE-2019-17571", "log4j:log4j")).orElseThrow();
        assertEquals("<init>", socketServer.symbols().getFirst().method(), "constructors are not widened by CHA");
        assertTrue(socketServer.callGraphSound());
        assertFalse(catalog.find(advisory("GHSA-y", "CVE-2021-4104", "log4j:log4j")).orElseThrow().callGraphSound(),
                "appenders come from configuration files through reflection");
        for (String cve : List.of("CVE-2022-25857", "CVE-2022-38749", "CVE-2022-38750", "CVE-2022-38751",
                "CVE-2022-38752", "CVE-2022-41854")) {
            assertEquals("org.yaml.snakeyaml.parser.ParserImpl", catalog.find(advisory("GHSA-z", cve,
                    "org.yaml:snakeyaml")).orElseThrow().symbols().getFirst().className(), cve);
        }
        assertTrue(catalog.find(advisory("GHSA-z", "CVE-2022-25857", "org.yaml:snakeyaml-engine")).isEmpty());
    }

    @Test
    void teamFilesOverrideBuiltInEntries() throws Exception {
        Path file = Files.writeString(temp.resolve("team.json"), """
                {"version": 1, "entries": [{"ids": ["CVE-2022-1471"], "package": "org.yaml:snakeyaml",
                  "callGraphSound": false, "symbols": [{"class": "org.yaml.snakeyaml.Yaml", "method": "load"}]}]}""");
        JsonSymbolCatalog catalog = JsonSymbolCatalog.load(MAPPER, List.of(file));
        CatalogEntry entry = catalog.find(advisory("GHSA-mjmj-j48q-9wg2", "CVE-2022-1471", "org.yaml:snakeyaml")).orElseThrow();
        assertEquals("org.yaml.snakeyaml.Yaml", entry.symbols().getFirst().className());
        assertEquals(10, catalog.size());
    }

    @Test
    void theExampleTeamCatalogInTheDocsIsValid() throws Exception {
        JsonSymbolCatalog catalog = JsonSymbolCatalog.load(MAPPER, List.of(Path.of("docs/team-catalog.example.json")));
        assertEquals(11, catalog.size());
    }

    @Test
    void rejectsInvalidEntries() throws Exception {
        assertInvalid("{\"version\": 2, \"entries\": []}");
        assertInvalid(entry("\"ids\": [\"not-an-id\"]"));
        assertInvalid(entry("\"ids\": [\"CVE-2099-0001\"], \"callGraphSound\": \"yes\""));
        assertInvalid(entry("\"ids\": [\"CVE-2099-0001\"], \"callGraphSound\": true, \"typo\": 1"));
        assertInvalid("""
                {"version": 1, "entries": [{"ids": ["CVE-2099-0001"], "package": "g:a", "callGraphSound": true,
                  "symbols": [{"class": "a b", "method": "m"}]}]}""");
        assertInvalid("""
                {"version": 1, "entries": [{"ids": ["CVE-2099-0001"], "package": "g:a", "callGraphSound": true, "symbols": []}]}""");
        String one = "{\"ids\": [\"CVE-2099-0001\"], \"package\": \"g:a\", \"callGraphSound\": true, "
                + "\"symbols\": [{\"class\": \"a.B\", \"method\": \"m\"}]}";
        assertInvalid("{\"version\": 1, \"entries\": [" + one + ", " + one + "]}");
        assertThrows(InputException.class, () -> JsonSymbolCatalog.load(MAPPER, List.of(temp.resolve("missing.json"))));
    }

    private void assertInvalid(String json) throws Exception {
        Path file = Files.writeString(temp.resolve("c" + System.nanoTime() + ".json"), json);
        assertThrows(InputException.class, () -> JsonSymbolCatalog.load(MAPPER, List.of(file)), json);
    }

    private static String entry(String fields) {
        return "{\"version\": 1, \"entries\": [{" + fields + ", \"package\": \"g:a\", "
                + "\"symbols\": [{\"class\": \"a.B\", \"method\": \"m\"}]}]}";
    }

    static Advisory advisory(String id, String alias, String pkg) {
        return new Advisory(id, List.of(alias), "", "", Severity.HIGH, null, pkg, List.of(), List.of(), List.of());
    }
}
