package io.github.yashringe.reachability.application.service;

import io.github.yashringe.reachability.application.model.TriageReport;
import io.github.yashringe.reachability.application.model.TriageRequest;
import io.github.yashringe.reachability.application.model.TriageSettings;
import io.github.yashringe.reachability.application.port.AdvisorySource;
import io.github.yashringe.reachability.application.port.CodeAnalyzer;
import io.github.yashringe.reachability.application.port.DependencyReader;
import io.github.yashringe.reachability.application.port.InputException;
import io.github.yashringe.reachability.application.port.SymbolAdvisor;
import io.github.yashringe.reachability.application.port.SymbolCatalog;
import io.github.yashringe.reachability.domain.model.AcceptedRisk;
import io.github.yashringe.reachability.domain.model.Advisory;
import io.github.yashringe.reachability.domain.model.CatalogEntry;
import io.github.yashringe.reachability.domain.model.Coordinates;
import io.github.yashringe.reachability.domain.model.Dependency;
import io.github.yashringe.reachability.domain.model.Finding;
import io.github.yashringe.reachability.domain.model.MethodRef;
import io.github.yashringe.reachability.domain.model.Severity;
import io.github.yashringe.reachability.domain.model.Verdict;
import io.github.yashringe.reachability.domain.model.VulnerableSymbol;
import io.github.yashringe.reachability.domain.service.CallGraph;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static io.github.yashringe.reachability.testing.Data.advisory;
import static io.github.yashringe.reachability.testing.Data.dependency;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TriageServiceTest {

    static final Dependency LIB = dependency("com.example:lib:1.0", true);
    static final Dependency OTHER = dependency("com.example:other:2.0", false);
    static final MethodRef MAIN = new MethodRef("app/Main", "main", "([Ljava/lang/String;)V");
    static final MethodRef DANGER = new MethodRef("lib/Danger", "run", "()V");
    static final MethodRef QUIET = new MethodRef("lib/Quiet", "hum", "()V");
    static final Instant NOW = Instant.parse("2026-11-14T12:00:00Z");

    final Map<Coordinates, List<Advisory>> advisories = new HashMap<>();
    final List<CatalogEntry> catalog = new ArrayList<>();
    final Map<MethodRef, List<MethodRef>> edges = new HashMap<>();
    final Map<String, Set<String>> declaredInLib = new HashMap<>();
    final FakeAnalyzer analyzer = new FakeAnalyzer();
    final FakeAdvisor advisor = new FakeAdvisor();
    List<Dependency> dependencies = List.of(LIB, OTHER);
    Set<Coordinates> jars = Set.of(LIB.coordinates(), OTHER.coordinates());

    @BeforeEach
    void setUp() {
        edges.put(MAIN, List.of(DANGER));
        declaredInLib.put("lib.Danger", Set.of("run", "<init>"));
        declaredInLib.put("lib.Quiet", Set.of("hum"));
    }

    @Test
    void catalogSymbolsDecideReachableAndNotReachable() throws Exception {
        Advisory reachable = advisory("GHSA-r", "com.example:lib", Severity.HIGH, 8.0, "0", "1.2");
        Advisory unreachable = advisory("GHSA-n", "com.example:lib", Severity.CRITICAL, 9.8, "0", "1.1");
        advisories.put(LIB.coordinates(), List.of(unreachable, reachable));
        catalog.add(entry("GHSA-r", "lib.Danger", "run", true));
        catalog.add(entry("GHSA-n", "lib.Quiet", "hum", true));

        TriageReport report = service(TriageSettings.defaults(), null).triage(request());

        assertEquals(2, report.findings().size());
        Finding first = report.findings().getFirst();
        assertEquals(Verdict.REACHABLE, first.verdict(), "reachable findings come first, even if less severe");
        assertEquals(List.of(MAIN, DANGER), first.path());
        assertEquals("1.2", first.fixVersion());
        assertEquals("note", first.catalogNote());
        assertEquals(Verdict.NOT_REACHABLE, report.findings().get(1).verdict());
        assertEquals("1.2", report.fixPlan().getFirst().targetVersion());
        assertEquals(NOW, report.generatedAt());
        assertTrue(analyzer.closed, "jars are closed after the analysis");
        assertEquals("none", report.symbolAdvisor());
    }

    @Test
    void anUnsoundCatalogEntryOrAnIncompleteAnalysisNeverGivesNotReachable() throws Exception {
        advisories.put(LIB.coordinates(), List.of(advisory("GHSA-n", "com.example:lib", Severity.HIGH, 8.0, "0", "2")));
        catalog.add(entry("GHSA-n", "lib.Quiet", "hum", false));
        assertEquals(Verdict.UNKNOWN, service(TriageSettings.defaults(), null).triage(request()).findings().getFirst().verdict());

        catalog.clear();
        catalog.add(entry("GHSA-n", "lib.Quiet", "hum", true));
        analyzer.complete = false;
        TriageReport report = service(TriageSettings.defaults(), null).triage(request());
        assertEquals(Verdict.UNKNOWN, report.findings().getFirst().verdict());
        assertFalse(report.statistics().analysisComplete());
    }

    @Test
    void catalogSymbolsThatAreNotInTheJarGiveUnknown() throws Exception {
        advisories.put(LIB.coordinates(), List.of(advisory("GHSA-n", "com.example:lib", Severity.HIGH, 8.0, "0", "2")));
        catalog.add(entry("GHSA-n", "lib.Renamed", "hum", true));
        Finding f = service(TriageSettings.defaults(), null).triage(request()).findings().getFirst();
        assertEquals(Verdict.UNKNOWN, f.verdict());
        assertTrue(f.reason().contains("not found in this version"), f.reason());
    }

    @Test
    void onlyTheVulnerableMethodsPresentInThisVersionAreSearched() throws Exception {
        advisories.put(LIB.coordinates(), List.of(advisory("GHSA-n", "com.example:lib", Severity.HIGH, 8.0, "0", "2")));
        catalog.add(new CatalogEntry(List.of("GHSA-n"), "com.example:lib", List.of(
                new VulnerableSymbol("lib.Quiet", "hum", VulnerableSymbol.Source.CATALOG),
                new VulnerableSymbol("lib.AddedLater", "run", VulnerableSymbol.Source.CATALOG)), true, ""));
        TriageReport report = service(TriageSettings.defaults(), null).triage(request());
        Finding f = report.findings().getFirst();
        assertEquals(Verdict.NOT_REACHABLE, f.verdict(), "a method this version does not have cannot run");
        assertEquals(List.of(new VulnerableSymbol("lib.Quiet", "hum", VulnerableSymbol.Source.CATALOG)), f.symbols());
        assertTrue(report.warnings().stream().anyMatch(w -> w.contains("lib.AddedLater.run") && w.contains("not in")),
                report.warnings().toString());
    }

    @Test
    void acceptedRisksMarkFindingsUntilTheyExpire() throws Exception {
        advisories.put(LIB.coordinates(), List.of(
                advisory("GHSA-r", "com.example:lib", Severity.HIGH, 8.0, "0", "1.2"),
                advisory("GHSA-x", "com.example:lib", Severity.HIGH, 8.0, "0", "1.2")));
        catalog.add(entry("GHSA-r", "lib.Danger", "run", true));
        java.time.LocalDate today = java.time.LocalDate.of(2026, 11, 14);
        List<AcceptedRisk> risks = List.of(
                new AcceptedRisk("GHSA-r", "com.example:lib", "behind the VPN", "EXC-1", today),
                new AcceptedRisk("GHSA-x", null, "old", null, today.minusDays(1)),
                new AcceptedRisk("CVE-2000-0001", null, "long gone", null, today.plusDays(30)));
        TriageReport report = service(TriageSettings.defaults(), null)
                .triage(new TriageRequest(Path.of("bom.json"), List.of(Path.of("classes")), risks));
        Finding reachable = report.findings().stream().filter(f -> f.advisory().id().equals("GHSA-r")).findFirst().orElseThrow();
        assertTrue(reachable.accepted(), "valid on its last day");
        assertEquals("EXC-1", reachable.acceptance().reference());
        assertFalse(report.findings().stream().filter(f -> f.advisory().id().equals("GHSA-x")).findFirst().orElseThrow()
                .accepted(), "expired yesterday");
        assertTrue(report.warnings().stream().anyMatch(w -> w.contains("expired on 2026-11-13")), report.warnings().toString());
        assertTrue(report.warnings().stream().anyMatch(w -> w.contains("CVE-2000-0001") && w.contains("matches no finding")));
        assertTrue(report.warnings().stream().anyMatch(w -> w.endsWith(" in com.example:lib:1.0 ends today (2026-11-14); "
                + "fix the finding or renew the acceptance.")), report.warnings().toString());
    }

    @Test
    void acceptancesThatEndSoonAreAnnouncedTwoWeeksAhead() throws Exception {
        advisories.put(LIB.coordinates(), List.of(advisory("GHSA-r", "com.example:lib", Severity.HIGH, 8.0, "0", "1.2")));
        java.time.LocalDate today = java.time.LocalDate.of(2026, 11, 14);
        for (int days : new int[] {1, 14, 15}) {
            TriageReport report = service(TriageSettings.defaults(), null).triage(new TriageRequest(Path.of("bom.json"),
                    List.of(Path.of("classes")), List.of(new AcceptedRisk("GHSA-r", null, "r", null, today.plusDays(days)))));
            assertTrue(report.findings().getFirst().accepted());
            List<String> notices = report.warnings().stream().filter(w -> w.contains(" ends ")).toList();
            switch (days) {
                case 1 -> assertTrue(notices.getFirst().contains("ends tomorrow (2026-11-15)"), notices.toString());
                case 14 -> assertTrue(notices.getFirst().contains("ends in 14 days (2026-11-28)"), notices.toString());
                default -> assertTrue(notices.isEmpty(), notices.toString());
            }
        }
    }

    @Test
    void unusableInputIsAnErrorNotACleanReport() {
        dependencies = List.of();
        InputException empty = assertThrows(InputException.class,
                () -> service(TriageSettings.defaults(), null).triage(request()));
        assertTrue(empty.getMessage().contains("no Maven dependencies"));

        dependencies = List.of(LIB, OTHER);
        jars = Set.of();
        advisories.put(LIB.coordinates(), List.of(advisory("GHSA-r", "com.example:lib", Severity.HIGH, 8.0, "0", "1.2")));
        InputException noJars = assertThrows(InputException.class,
                () -> service(TriageSettings.defaults(), null).triage(request()));
        assertTrue(noJars.getMessage().contains("None of the 2 dependency jars were found"), noJars.getMessage());
    }

    @Test
    void missingJarsDoNotMatterWithoutAdvisories() throws Exception {
        jars = Set.of();
        assertTrue(service(TriageSettings.defaults(), null).triage(request()).findings().isEmpty());
    }

    @Test
    void aMissingJarGivesUnknownAndAWarning() throws Exception {
        jars = Set.of(LIB.coordinates());
        advisories.put(OTHER.coordinates(), List.of(advisory("GHSA-o", "com.example:other", Severity.LOW, 3.0, "0", "2.1")));
        TriageReport report = service(TriageSettings.defaults(), null).triage(request());
        assertEquals(Verdict.UNKNOWN, report.findings().getFirst().verdict());
        assertTrue(report.warnings().stream().anyMatch(w -> w.contains("Jar not found for vulnerable dependency")));
        assertEquals(1, report.statistics().jarsMissing());
    }

    @Test
    void callsIntoUnknownClassesWithAMissingJarMeanNoPathProvesNothing() throws Exception {
        advisories.put(LIB.coordinates(), List.of(advisory("GHSA-n", "com.example:lib", Severity.HIGH, 8.0, "0", "2")));
        catalog.add(entry("GHSA-n", "lib.Quiet", "hum", true));
        analyzer.unresolved = Set.of("com.example.common.Config", "com.example.common.Loader", "a.B", "c.D");

        TriageReport allJars = service(TriageSettings.defaults(), null).triage(request());
        assertEquals(Verdict.NOT_REACHABLE, allJars.findings().getFirst().verdict(),
                "with every jar present, unknown classes are not on the class path and cannot run");

        jars = Set.of(LIB.coordinates());
        TriageReport report = service(TriageSettings.defaults(), null).triage(request());
        Finding f = report.findings().getFirst();
        assertEquals(Verdict.UNKNOWN, f.verdict());
        assertTrue(f.reason().contains("incomplete"), f.reason());
        assertFalse(report.statistics().analysisComplete());
        assertTrue(report.warnings().stream().anyMatch(w -> w.contains("(a.B, c.D, com.example.common.Config and 1 more)")
                && w.contains("1 dependency jar is missing (com.example:other:2.0)") && w.contains("--jars-dir")),
                report.warnings().toString());

        analyzer.unresolved = Set.of();
        assertEquals(Verdict.NOT_REACHABLE, service(TriageSettings.defaults(), null).triage(request())
                .findings().getFirst().verdict(), "a missing jar that the explored code never calls does not matter");
    }

    @Test
    void modelSuggestionsAreCheckedAgainstTheJarAndCanOnlyRaiseTheVerdict() throws Exception {
        Advisory a = new Advisory("GHSA-m", List.of(), "Flaw in Danger and Quiet", "", Severity.HIGH, 7.5,
                "com.example:lib", List.of(), List.of(), List.of());
        advisories.put(LIB.coordinates(), List.of(a));
        advisor.suggestions = List.of(
                new SymbolAdvisor.Suggestion("lib.Danger", "run"),
                new SymbolAdvisor.Suggestion("lib.Invented", "run"),     // not a candidate
                new SymbolAdvisor.Suggestion("lib.Danger", "missing"),   // not declared
                new SymbolAdvisor.Suggestion("lib.Danger", "bad name"));  // not a Java name
        TriageReport report = service(new TriageSettings(10_000, true, false, 5), advisor).triage(request());
        Finding f = report.findings().getFirst();
        assertEquals(Verdict.REACHABLE, f.verdict());
        assertEquals(List.of(new VulnerableSymbol("lib.Danger", "run", VulnerableSymbol.Source.MODEL)), f.symbols());
        assertTrue(f.usesModelSymbols());
        assertEquals(Set.of("lib.Danger", "lib.Quiet"), advisor.lastCandidates.keySet(), "only mentioned classes are offered");
        assertTrue(report.warnings().stream().anyMatch(w -> w.contains("Ignored 3 suggested method(s)")));

        advisor.suggestions = List.of(new SymbolAdvisor.Suggestion("lib.Quiet", "hum"));
        Finding unreached = service(new TriageSettings(10_000, true, false, 5), advisor).triage(request()).findings().getFirst();
        assertEquals(Verdict.UNKNOWN, unreached.verdict(), "a model cannot dismiss a finding");
    }

    @Test
    void modelCallsStayWithinTheBudgetAndFailuresBecomeWarnings() throws Exception {
        List<Advisory> many = new ArrayList<>();
        for (int i = 0; i < 5; i++) {
            many.add(new Advisory("GHSA-" + i, List.of(), "Danger again", "", Severity.HIGH, 7.0, "com.example:lib",
                    List.of(), List.of(), List.of()));
        }
        advisories.put(LIB.coordinates(), many);
        advisor.failSuggest = true;
        TriageReport report = service(new TriageSettings(10_000, true, true, 2), advisor).triage(request());
        assertEquals(2, advisor.calls);
        assertEquals(2, report.statistics().modelCalls());
        assertEquals(2, report.warnings().stream().filter(w -> w.startsWith("No symbol suggestion")).count());
        assertTrue(report.findings().stream().allMatch(f -> f.verdict() == Verdict.UNKNOWN));
    }

    @Test
    void explanationsAreSanitisedAndOnlyForReachableFindings() throws Exception {
        advisories.put(LIB.coordinates(), List.of(
                advisory("GHSA-r", "com.example:lib", Severity.HIGH, 8.0, "0", "1.2"),
                advisory("GHSA-n", "com.example:lib", Severity.HIGH, 8.0, "0", "1.2")));
        catalog.add(entry("GHSA-r", "lib.Danger", "run", true));
        catalog.add(entry("GHSA-n", "lib.Quiet", "hum", true));
        advisor.explanation = "Line one.\u0007\n\n\n\nLine   two." + "x".repeat(2000);
        TriageReport report = service(new TriageSettings(10_000, false, true, 5), advisor).triage(request());
        Finding reachable = report.findings().getFirst();
        assertTrue(reachable.explanation().startsWith("Line one.\n\nLine two."), reachable.explanation());
        assertTrue(reachable.explanation().length() <= 801);
        assertNull(report.findings().get(1).explanation());
        assertEquals(1, advisor.calls);
    }

    @Test
    void aliasesOfTheSameVulnerabilityAreReportedOnce() throws Exception {
        Advisory ghsa = new Advisory("GHSA-a", List.of("CVE-2099-1"), "", "", Severity.HIGH, 8.0, "com.example:lib",
                List.of(), List.of(), List.of());
        Advisory cve = new Advisory("CVE-2099-1", List.of("GHSA-a"), "", "", Severity.HIGH, 8.0, "com.example:lib",
                List.of(), List.of(), List.of());
        advisories.put(LIB.coordinates(), List.of(cve, ghsa));
        TriageReport report = service(TriageSettings.defaults(), null).triage(request());
        assertEquals(1, report.findings().size());
        assertEquals("GHSA-a", report.findings().getFirst().advisory().id(), "the GHSA record is preferred");
    }

    @Test
    void noAdvisoriesMeansNoExploration() throws Exception {
        TriageReport report = service(TriageSettings.defaults(), null).triage(request());
        assertTrue(report.findings().isEmpty());
        assertEquals(0, report.statistics().methodsVisited());
        assertTrue(report.statistics().analysisComplete());
    }

    @Test
    void failuresAreNotTurnedIntoCleanReports() {
        analyzer.applicationClasses = 0;
        InputException e = assertThrows(InputException.class, () -> service(TriageSettings.defaults(), null).triage(request()));
        assertTrue(e.getMessage().contains("No application classes"));
        assertTrue(analyzer.closed);

        analyzer.applicationClasses = 3;
        AdvisorySource failing = c -> {
            throw new AdvisorySource.LookupException("OSV down", null);
        };
        TriageService service = new TriageService(reader(), failing, c -> Optional.empty(), analyzer, catalog(), null,
                TriageSettings.defaults(), Clock.fixed(NOW, ZoneOffset.UTC));
        assertThrows(AdvisorySource.LookupException.class, () -> service.triage(request()));
    }

    // ------------------------------------------------------------------ wiring and fakes

    TriageService service(TriageSettings settings, SymbolAdvisor advisor) {
        return new TriageService(reader(), c -> advisories, c -> jars.contains(c) ? Optional.of(Path.of(c.artifactId() + ".jar"))
                : Optional.empty(), analyzer, catalog(), advisor, settings, Clock.fixed(NOW, ZoneOffset.UTC));
    }

    DependencyReader reader() {
        return file -> new DependencyReader.DependencySet("com.example:app:1.0.0", dependencies, List.of());
    }

    SymbolCatalog catalog() {
        return new SymbolCatalog() {
            @Override
            public Optional<CatalogEntry> find(Advisory advisory) {
                return catalog.stream().filter(e -> e.covers(advisory)).findFirst();
            }

            @Override
            public int size() {
                return catalog.size();
            }
        };
    }

    static TriageRequest request() {
        return new TriageRequest(Path.of("bom.json"), List.of(Path.of("classes")));
    }

    static CatalogEntry entry(String id, String className, String method, boolean sound) {
        return new CatalogEntry(List.of(id), "com.example:lib",
                List.of(new VulnerableSymbol(className, method, VulnerableSymbol.Source.CATALOG)), sound, "note");
    }

    final class FakeAnalyzer implements CodeAnalyzer {
        boolean complete = true;
        boolean closed;
        int applicationClasses = 3;
        Set<String> unresolved = Set.of();

        @Override
        public AnalyzedCode analyze(List<Path> roots, Map<Coordinates, Path> dependencyJars) {
            closed = false;
            CallGraph graph = new CallGraph() {
                @Override
                public Collection<MethodRef> entryPoints() {
                    return List.of(MAIN);
                }

                @Override
                public Collection<MethodRef> callees(MethodRef method) {
                    return edges.getOrDefault(method, List.of());
                }
            };
            return new AnalyzedCode() {
                @Override
                public CallGraph callGraph() {
                    return graph;
                }

                @Override
                public Optional<DeclaredCode> declaredIn(Coordinates dependency) {
                    if (!dependencyJars.containsKey(dependency)) {
                        return Optional.empty();
                    }
                    return Optional.of(new DeclaredCode(dependency.equals(LIB.coordinates()) ? declaredInLib : Map.of()));
                }

                @Override
                public boolean complete() {
                    return complete;
                }

                @Override
                public Set<String> unresolvedTypes() {
                    return unresolved;
                }

                @Override
                public List<String> warnings() {
                    return List.of();
                }

                @Override
                public int applicationClasses() {
                    return applicationClasses;
                }

                @Override
                public void close() {
                    closed = true;
                }
            };
        }
    }

    static final class FakeAdvisor implements SymbolAdvisor {
        List<Suggestion> suggestions = List.of();
        String explanation = "It is reachable.";
        boolean failSuggest;
        int calls;
        Map<String, Set<String>> lastCandidates = Map.of();

        @Override
        public List<Suggestion> suggest(Advisory advisory, Map<String, Set<String>> candidates) throws AdvisorException {
            calls++;
            lastCandidates = candidates;
            if (failSuggest) {
                throw new AdvisorException("model unavailable", null);
            }
            return suggestions;
        }

        @Override
        public String explain(ExplanationRequest request) {
            calls++;
            return explanation;
        }

        @Override
        public String name() {
            return "fake";
        }
    }
}
