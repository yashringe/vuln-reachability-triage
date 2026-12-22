package io.github.yashringe.reachability.application.service;

import io.github.yashringe.reachability.application.model.TriageReport;
import io.github.yashringe.reachability.application.model.TriageRequest;
import io.github.yashringe.reachability.application.model.TriageSettings;
import io.github.yashringe.reachability.application.port.AdvisorySource;
import io.github.yashringe.reachability.application.port.ArtifactResolver;
import io.github.yashringe.reachability.application.port.CodeAnalyzer;
import io.github.yashringe.reachability.application.port.CodeAnalyzer.AnalyzedCode;
import io.github.yashringe.reachability.application.port.CodeAnalyzer.DeclaredCode;
import io.github.yashringe.reachability.application.port.DependencyReader;
import io.github.yashringe.reachability.application.port.DependencyReader.DependencySet;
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
import io.github.yashringe.reachability.domain.model.Verdict;
import io.github.yashringe.reachability.domain.model.VulnerableSymbol;
import io.github.yashringe.reachability.domain.service.Advisories;
import io.github.yashringe.reachability.domain.service.CallGraph;
import io.github.yashringe.reachability.domain.service.AffectedVersions;
import io.github.yashringe.reachability.domain.service.FixPlanner;
import io.github.yashringe.reachability.domain.service.Reachability;
import io.github.yashringe.reachability.domain.service.TriagePolicy;
import io.github.yashringe.reachability.domain.service.TriagePolicy.Decision;
import io.github.yashringe.reachability.domain.service.TriagePolicy.Evidence;

import java.nio.file.Path;
import java.time.Clock;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Predicate;

/**
 * The use case: SBOM → advisories → call graph → one verdict per advisory and dependency.
 * <p>
 * Deterministic code decides every verdict. The optional symbol advisor (a language model) can
 * only add candidate methods, which are checked against the jar, and write explanations.
 */
public final class TriageService {

    /** An acceptance that ends within this many days gets a warning, before the build starts failing. */
    static final int ACCEPTANCE_NOTICE_DAYS = 14;

    private static final Comparator<Finding> ORDER = Comparator
            .comparing(Finding::verdict)
            .thenComparing((Finding f) -> f.advisory().severity(), Comparator.reverseOrder())
            .thenComparing((Finding f) -> f.advisory().score() == null ? -1.0 : f.advisory().score(),
                    Comparator.reverseOrder())
            .thenComparing(f -> f.dependency().coordinates().display())
            .thenComparing(f -> f.advisory().displayId());

    private final DependencyReader dependencyReader;
    private final AdvisorySource advisorySource;
    private final ArtifactResolver artifactResolver;
    private final CodeAnalyzer codeAnalyzer;
    private final SymbolCatalog catalog;
    private final SymbolAdvisor advisor;
    private final TriageSettings settings;
    private final Clock clock;

    /**
     * @param advisor may be null; then advisories outside the catalog stay UNKNOWN unless a path is found
     */
    public TriageService(DependencyReader dependencyReader, AdvisorySource advisorySource,
                         ArtifactResolver artifactResolver, CodeAnalyzer codeAnalyzer, SymbolCatalog catalog,
                         SymbolAdvisor advisor, TriageSettings settings, Clock clock) {
        this.dependencyReader = Objects.requireNonNull(dependencyReader);
        this.advisorySource = Objects.requireNonNull(advisorySource);
        this.artifactResolver = Objects.requireNonNull(artifactResolver);
        this.codeAnalyzer = Objects.requireNonNull(codeAnalyzer);
        this.catalog = Objects.requireNonNull(catalog);
        this.advisor = advisor;
        this.settings = Objects.requireNonNull(settings);
        this.clock = Objects.requireNonNull(clock);
    }

    public TriageReport triage(TriageRequest request) throws InputException, AdvisorySource.LookupException {
        List<String> warnings = new ArrayList<>();
        DependencySet dependencySet = dependencyReader.read(request.sbom());
        warnings.addAll(dependencySet.warnings());
        List<Dependency> dependencies = dependencySet.dependencies();
        if (dependencies.isEmpty()) {
            // An SBOM from the wrong tool or the wrong module would otherwise give a clean report
            throw new InputException("The SBOM lists no Maven dependencies: " + request.sbom()
                    + ". Check that it was generated for this project with cyclonedx-maven-plugin.");
        }

        Map<Coordinates, List<Advisory>> found = advisorySource.advisoriesFor(
                dependencies.stream().map(Dependency::coordinates).toList());
        Map<Dependency, List<Advisory>> affected = new LinkedHashMap<>();
        int advisoryCount = 0;
        for (Dependency dependency : dependencies) {
            List<Advisory> advisories = new ArrayList<>(found.getOrDefault(dependency.coordinates(), List.of()));
            advisories.sort(Comparator.comparing((Advisory a) -> !a.id().startsWith("GHSA-")).thenComparing(Advisory::id));
            List<Advisory> distinct = Advisories.distinct(advisories);
            if (!distinct.isEmpty()) {
                affected.put(dependency, distinct);
                advisoryCount += distinct.size();
            }
        }

        Map<Coordinates, Path> jars = new LinkedHashMap<>();
        List<Coordinates> missing = new ArrayList<>();
        for (Dependency dependency : dependencies) {
            Optional<Path> jar = artifactResolver.jarFor(dependency.coordinates());
            if (jar.isPresent()) {
                jars.put(dependency.coordinates(), jar.get());
            } else {
                missing.add(dependency.coordinates());
                if (affected.containsKey(dependency)) {
                    warnings.add("Jar not found for vulnerable dependency " + dependency.coordinates().display()
                            + " in " + artifactResolver.description() + ".");
                }
            }
        }
        if (!affected.isEmpty() && jars.isEmpty()) {
            // Every finding would be UNKNOWN, which the default policy does not fail on: refuse instead
            throw new InputException("None of the " + dependencies.size() + " dependency jars were found in "
                    + artifactResolver.description() + ". Download them first (mvn dependency:go-offline) "
                    + "or point the tool at them (--maven-repo, --gradle-cache, --jars-dir).");
        }
        if (!missing.isEmpty()) {
            warnings.add(missing.size() + " of " + dependencies.size() + " dependency jars not found; "
                    + "calls into them are not followed.");
        }

        try (AnalyzedCode code = codeAnalyzer.analyze(request.applicationRoots(), jars)) {
            return assessAll(dependencySet.name(), dependencies.size(), affected, advisoryCount, jars.size(), missing,
                    code, request, warnings);
        }
    }

    private TriageReport assessAll(String application, int dependencyCount, Map<Dependency, List<Advisory>> affected,
                                   int advisoryCount, int jarsAnalysed, List<Coordinates> jarsMissing,
                                   AnalyzedCode code, TriageRequest request, List<String> warnings)
            throws InputException {
        if (code.applicationClasses() == 0) {
            throw new InputException("No application classes found in " + request.applicationRoots()
                    + ". Build the project first and pass target/classes (--classes) or the packaged jar (--jar).");
        }
        // Nothing to look for: skip the exploration, which is the expensive part
        CallGraph graph = affected.isEmpty() ? CallGraph.empty() : code.callGraph();
        Reachability reachability = Reachability.explore(graph, settings.maxMethods());
        boolean complete = reachability.complete() && code.complete();
        warnings.addAll(code.warnings());
        if (!reachability.complete()) {
            warnings.add("Call graph exploration stopped after " + reachability.visitedMethods()
                    + " methods (--max-methods). Findings without a path are UNKNOWN.");
        }
        Set<String> unresolved = new TreeSet<>(code.unresolvedTypes()); // sorted for a stable report
        if (!jarsMissing.isEmpty() && !unresolved.isEmpty()) {
            // The unknown classes may be in a missing jar, and their code may call anything
            complete = false;
            warnings.add("Reachable code uses classes that are in none of the analysed jars (" + sample(unresolved)
                    + ") while " + jarsMissing.size() + (jarsMissing.size() == 1 ? " dependency jar is" : " dependency jars are")
                    + " missing (" + sample(jarsMissing.stream().map(Coordinates::display).toList()) + "). Their code "
                    + "could lead to vulnerable methods, so findings without a path are UNKNOWN. Add the missing jars "
                    + "with --jars-dir (for a multi-module build: --jars-dir . after mvn package).");
        }

        ModelBudget budget = new ModelBudget(advisor == null ? 0 : settings.maxModelCalls());
        List<Finding> findings = new ArrayList<>();
        for (Map.Entry<Dependency, List<Advisory>> entry : affected.entrySet()) {
            for (Advisory advisory : entry.getValue()) {
                findings.add(assess(entry.getKey(), advisory, code, reachability, complete, budget, warnings));
            }
        }
        findings = explain(findings, budget, warnings);
        findings = applyAcceptedRisks(findings, request.acceptedRisks(), warnings);
        findings.sort(ORDER);

        TriageReport.Statistics statistics = new TriageReport.Statistics(dependencyCount, affected.size(),
                advisoryCount, jarsAnalysed, jarsMissing.size(), code.applicationClasses(), reachability.visitedMethods(),
                complete, budget.used());
        return new TriageReport(application, clock.instant(), findings, FixPlanner.plan(findings),
                statistics, warnings, advisor == null ? "none" : advisor.name());
    }

    /** The first three names and how many more there are. */
    private static String sample(Collection<String> names) {
        List<String> first = names.stream().limit(3).toList();
        return String.join(", ", first) + (names.size() > 3 ? " and " + (names.size() - 3) + " more" : "");
    }

    private Finding assess(Dependency dependency, Advisory advisory, AnalyzedCode code, Reachability reachability,
                           boolean complete, ModelBudget budget, List<String> warnings) {
        Optional<DeclaredCode> declared = code.declaredIn(dependency.coordinates());
        Optional<CatalogEntry> entry = catalog.find(advisory);
        List<VulnerableSymbol> symbols = List.of();
        boolean verified = false;
        boolean sound = false;
        if (entry.isPresent()) {
            sound = entry.get().callGraphSound();
            symbols = entry.get().symbols();
            if (declared.isPresent()) {
                // A method that does not exist in this version cannot run, so only the present ones are
                // searched. If none is present the entry probably names the wrong class: UNKNOWN.
                List<VulnerableSymbol> present = symbols.stream()
                        .filter(s -> declared.get().declares(s.className(), s.method())).toList();
                verified = !present.isEmpty();
                if (verified && present.size() < symbols.size()) {
                    warnings.add(advisory.displayId() + ": " + symbols.stream().filter(s -> !present.contains(s))
                            .map(VulnerableSymbol::display).toList() + " not in " + dependency.coordinates().display()
                            + "; checked the other vulnerable methods.");
                    symbols = present;
                }
            }
        } else if (declared.isPresent() && settings.suggestSymbols() && advisor != null) {
            symbols = SuggestedSymbols.ask(advisor, advisory, declared.get(), budget, warnings);
            verified = !symbols.isEmpty();
        }

        Optional<List<MethodRef>> path = Optional.empty();
        if (declared.isPresent() && !symbols.isEmpty()) {
            List<VulnerableSymbol> targets = symbols;
            Predicate<MethodRef> isTarget = m -> targets.stream().anyMatch(s -> s.matches(m));
            path = reachability.shortestPathTo(isTarget);
        }
        Decision decision = TriagePolicy.decide(new Evidence(symbols, declared.isPresent(), verified,
                path.isPresent(), complete, sound));
        String fix = AffectedVersions.smallestFixAbove(advisory, dependency.coordinates().version()).orElse(null);
        return new Finding(dependency, advisory, decision.verdict(), symbols,
                decision.verdict() == Verdict.REACHABLE ? path.orElseThrow() : List.of(),
                decision.reason(), entry.map(CatalogEntry::note).orElse(""), null, fix);
    }

    /**
     * Marks findings covered by an unexpired acceptance. Expired, unused and soon ending acceptances
     * become warnings.
     */
    private List<Finding> applyAcceptedRisks(List<Finding> findings, List<AcceptedRisk> risks, List<String> warnings) {
        LocalDate today = LocalDate.ofInstant(clock.instant(), ZoneOffset.UTC);
        List<Finding> result = new ArrayList<>(findings.size());
        Set<AcceptedRisk> used = new HashSet<>();
        for (Finding finding : findings) {
            Finding marked = finding;
            for (AcceptedRisk risk : risks) {
                if (!risk.covers(finding)) {
                    continue;
                }
                used.add(risk);
                if (risk.isExpired(today)) {
                    warnings.add("The acceptance of " + finding.advisory().displayId() + " in "
                            + finding.dependency().coordinates().display() + " expired on " + risk.expires()
                            + "; the finding counts again.");
                } else if (!marked.accepted()) {
                    marked = finding.withAcceptance(risk);
                    long days = risk.daysLeft(today);
                    if (days <= ACCEPTANCE_NOTICE_DAYS) {
                        warnings.add("The acceptance of " + finding.advisory().displayId() + " in "
                                + finding.dependency().coordinates().display() + " ends "
                                + (days == 0 ? "today" : days == 1 ? "tomorrow" : "in " + days + " days")
                                + " (" + risk.expires() + "); fix the finding or renew the acceptance.");
                    }
                }
            }
            result.add(marked);
        }
        for (AcceptedRisk risk : risks) {
            if (!used.contains(risk)) {
                warnings.add("Accepted risk " + risk.advisoryId() + (risk.packageName() == null ? "" : " for "
                        + risk.packageName()) + " matches no finding any more; it can be removed.");
            }
        }
        return result;
    }

    private List<Finding> explain(List<Finding> findings, ModelBudget budget, List<String> warnings) {
        List<Finding> result = new ArrayList<>(findings.size());
        for (Finding finding : findings) {
            if (finding.verdict() == Verdict.REACHABLE && settings.explainReachable() && advisor != null
                    && budget.tryAcquire()) {
                try {
                    String text = advisor.explain(new SymbolAdvisor.ExplanationRequest(
                            finding.advisory().displayId(), finding.advisory().summary(),
                            finding.dependency().coordinates().display(),
                            finding.path().stream().map(MethodRef::display).toList()));
                    String clean = Text.sanitize(text, 800);
                    result.add(clean.isEmpty() ? finding : finding.withExplanation(clean));
                    continue;
                } catch (SymbolAdvisor.AdvisorException e) {
                    warnings.add("No explanation for " + finding.advisory().displayId() + ": " + e.getMessage());
                }
            }
            result.add(finding);
        }
        return result;
    }
}
