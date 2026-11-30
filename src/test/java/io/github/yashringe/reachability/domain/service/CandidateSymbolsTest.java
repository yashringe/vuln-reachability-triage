package io.github.yashringe.reachability.domain.service;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CandidateSymbolsTest {

    static final List<String> JAR = List.of(
            "org.apache.commons.text.StringSubstitutor",
            "org.apache.commons.text.lookup.ScriptStringLookup",
            "org.apache.commons.text.lookup.ScriptStringLookup$1",
            "org.apache.commons.text.lookup.StringLookupFactory",
            "org.apache.commons.text.WordUtils");

    @Test
    void findsClassesBySimpleAndQualifiedName() {
        Set<String> found = CandidateSymbols.mentionedClasses(
                "Interpolation via org.apache.commons.text.lookup.StringLookupFactory and the StringSubstitutor "
                        + "class: the ScriptStringLookup runs scripts.", JAR);
        assertEquals(Set.of("org.apache.commons.text.StringSubstitutor",
                "org.apache.commons.text.lookup.ScriptStringLookup",
                "org.apache.commons.text.lookup.StringLookupFactory"), found);
    }

    @Test
    void ignoresClassesThatAreNotMentionedAndInnerClasses() {
        Set<String> found = CandidateSymbols.mentionedClasses("A flaw in WordUtils.", JAR);
        assertEquals(Set.of("org.apache.commons.text.WordUtils"), found);
        assertTrue(CandidateSymbols.mentionedClasses("Nothing relevant here.", JAR).isEmpty());
    }
}
