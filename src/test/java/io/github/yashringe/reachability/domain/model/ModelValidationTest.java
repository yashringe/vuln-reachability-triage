package io.github.yashringe.reachability.domain.model;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ModelValidationTest {

    @Test
    void coordinatesRejectPathTraversalAndOddCharacters() {
        assertThrows(IllegalArgumentException.class, () -> new Coordinates("..", "a", "1"));
        assertThrows(IllegalArgumentException.class, () -> new Coordinates("g", "a/../b", "1"));
        assertThrows(IllegalArgumentException.class, () -> new Coordinates("g", "a", "1 2"));
        assertThrows(IllegalArgumentException.class, () -> new Coordinates("g", "a", null));
        Coordinates c = new Coordinates("org.yaml", "snakeyaml", "1.33");
        assertEquals("org.yaml:snakeyaml", c.packageName());
        assertEquals("org.yaml:snakeyaml:1.33", c.toString());
        assertTrue(c.samePackage(new Coordinates("org.yaml", "snakeyaml", "2.0")));
    }

    @Test
    void aDirectDependencyHasNoChain() {
        Coordinates lib = new Coordinates("g", "lib", "1");
        assertThrows(IllegalArgumentException.class, () -> new Dependency(lib, true, List.of(new Coordinates("g", "p", "1"))));
        assertEquals(java.util.Optional.of(lib), new Dependency(lib, true).declaredAs());
    }

    @Test
    void symbolsMustBeValidJavaNames() {
        assertThrows(IllegalArgumentException.class, () -> new VulnerableSymbol("a b", "m", VulnerableSymbol.Source.CATALOG));
        assertThrows(IllegalArgumentException.class, () -> new VulnerableSymbol("a.B", "m()", VulnerableSymbol.Source.CATALOG));
        assertThrows(NullPointerException.class, () -> new VulnerableSymbol("a.B", "m", null));
        VulnerableSymbol s = new VulnerableSymbol("org.yaml.snakeyaml.constructor.Constructor$ConstructYamlObject",
                "construct", VulnerableSymbol.Source.CATALOG);
        assertTrue(s.matches(new MethodRef("org/yaml/snakeyaml/constructor/Constructor$ConstructYamlObject",
                "construct", "(Lorg/yaml/snakeyaml/nodes/Node;)Ljava/lang/Object;")));
        assertFalse(s.matches(new MethodRef("org/yaml/snakeyaml/constructor/Constructor", "construct", "()V")));
        new VulnerableSymbol("a.B", "<init>", VulnerableSymbol.Source.MODEL);
    }

    @Test
    void methodRefsReadLikeJava() {
        assertEquals("lib.X.run(String[], int, long[][], Map)",
                new MethodRef("lib/X", "run", "([Ljava/lang/String;I[[JLjava/util/Map;)V").display());
        assertEquals("lib.X.<init>()", new MethodRef("lib/X", "<init>", "()V").display());
    }

    @Test
    void reachableFindingsCarryTheirPathAndOthersDoNot() {
        Dependency d = new Dependency(new Coordinates("g", "a", "1"), true);
        Advisory a = new Advisory("GHSA-x", null, null, null, null, null, "g:a", null, null, null);
        assertEquals(Severity.UNKNOWN, a.severity());
        assertEquals("GHSA-x", a.displayId());
        assertThrows(IllegalArgumentException.class,
                () -> new Finding(d, a, Verdict.REACHABLE, List.of(), List.of(), "r", "", null, null));
        assertThrows(IllegalArgumentException.class, () -> new Finding(d, a, Verdict.UNKNOWN, List.of(),
                List.of(new MethodRef("a/B", "c", "()V")), "r", "", null, null));
    }

    @Test
    void advisoriesPreferTheCveAsDisplayId() {
        Advisory a = new Advisory("GHSA-jfh8-c2jp-5v3q", List.of("CVE-2021-44228"), "", "", Severity.CRITICAL, 10.0,
                "org.apache.logging.log4j:log4j-core", List.of(), List.of(), List.of());
        assertEquals("CVE-2021-44228", a.displayId());
        assertTrue(a.hasId("cve-2021-44228"));
        assertFalse(a.hasId("CVE-2021-45046"));
    }

    @Test
    void catalogEntriesNeedReviewedSymbols() {
        assertThrows(IllegalArgumentException.class, () -> new CatalogEntry(List.of("CVE-1"), "g:a",
                List.of(new VulnerableSymbol("a.B", "c", VulnerableSymbol.Source.MODEL)), true, ""));
        assertThrows(IllegalArgumentException.class, () -> new CatalogEntry(List.of(), "g:a",
                List.of(new VulnerableSymbol("a.B", "c", VulnerableSymbol.Source.CATALOG)), true, ""));
    }

    @Test
    void severityOrderAndParsing() {
        assertEquals(Severity.MEDIUM, Severity.parse("MODERATE"));
        assertEquals(Severity.UNKNOWN, Severity.parse("bogus"));
        assertEquals(Severity.CRITICAL, Severity.fromScore(9.0));
        assertEquals(Severity.HIGH, Severity.fromScore(8.9));
        assertEquals(Severity.LOW, Severity.fromScore(0.1));
        assertEquals(Severity.UNKNOWN, Severity.fromScore(0.0));
        assertTrue(Severity.HIGH.atLeast(Severity.MEDIUM));
    }
}
