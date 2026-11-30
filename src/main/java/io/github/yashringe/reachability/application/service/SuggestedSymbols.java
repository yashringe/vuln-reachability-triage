package io.github.yashringe.reachability.application.service;

import io.github.yashringe.reachability.application.port.CodeAnalyzer.DeclaredCode;
import io.github.yashringe.reachability.application.port.SymbolAdvisor;
import io.github.yashringe.reachability.domain.model.Advisory;
import io.github.yashringe.reachability.domain.model.VulnerableSymbol;
import io.github.yashringe.reachability.domain.service.CandidateSymbols;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;

/**
 * Asks the advisor for vulnerable methods and keeps only answers that are real: the class must
 * be one of the candidates taken from the jar and must declare the method.
 */
final class SuggestedSymbols {

    static final int MAX_SYMBOLS = 10;
    private static final int MAX_METHODS_PER_CLASS = 60;

    private SuggestedSymbols() {
    }

    static List<VulnerableSymbol> ask(SymbolAdvisor advisor, Advisory advisory, DeclaredCode declared,
                                      ModelBudget budget, List<String> warnings) {
        Set<String> classes = CandidateSymbols.mentionedClasses(advisory.summary() + "\n" + advisory.details(),
                new TreeSet<>(declared.classNames()));
        if (classes.isEmpty() || !budget.tryAcquire()) {
            return List.of();
        }
        Map<String, Set<String>> candidates = new LinkedHashMap<>();
        for (String className : classes) {
            Set<String> methods = new TreeSet<>(declared.methodsOf(className));
            methods.remove("<clinit>");
            candidates.put(className, methods.stream().limit(MAX_METHODS_PER_CLASS)
                    .collect(Collectors.toCollection(LinkedHashSet::new)));
        }
        List<SymbolAdvisor.Suggestion> suggestions;
        try {
            suggestions = advisor.suggest(advisory, candidates);
        } catch (SymbolAdvisor.AdvisorException e) {
            warnings.add("No symbol suggestion for " + advisory.displayId() + ": " + e.getMessage());
            return List.of();
        }
        List<VulnerableSymbol> accepted = new ArrayList<>();
        int rejected = 0;
        for (SymbolAdvisor.Suggestion s : suggestions) {
            if (s == null || s.className() == null || s.method() == null) {
                rejected++;
                continue;
            }
            if (!candidates.containsKey(s.className()) || !declared.declares(s.className(), s.method())) {
                rejected++;
                continue;
            }
            VulnerableSymbol symbol;
            try {
                symbol = new VulnerableSymbol(s.className(), s.method(), VulnerableSymbol.Source.MODEL);
            } catch (IllegalArgumentException e) {
                rejected++; // e.g. Kotlin method names with spaces
                continue;
            }
            if (!accepted.contains(symbol)) {
                accepted.add(symbol);
            }
            if (accepted.size() >= MAX_SYMBOLS) {
                break;
            }
        }
        if (rejected > 0) {
            warnings.add("Ignored " + rejected + " suggested method(s) for " + advisory.displayId()
                    + " that do not exist in the dependency.");
        }
        return List.copyOf(accepted);
    }
}
