package io.github.yashringe.reachability.domain.service;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Finds classes of a dependency that an advisory text talks about. Advisories mention class
 * names like "JndiLookup" or "org.apache.commons.text.StringSubstitutor"; only classes that
 * really exist in the jar can become candidates, so a model choosing among them cannot
 * invent a method that does not exist.
 */
public final class CandidateSymbols {

    private static final Pattern QUALIFIED = Pattern.compile("\\b([a-z][a-z0-9_]*(?:\\.[a-z][a-z0-9_]*)+\\.[A-Z][A-Za-z0-9_$]*)");
    /** Capitalised words such as "Constructor" or "JndiLookup"; only words that name a class in the jar count. */
    private static final Pattern CAPITALISED = Pattern.compile("\\b([A-Z][A-Za-z0-9_$]*[a-z][A-Za-z0-9_$]*)\\b");
    private static final int MAX_CANDIDATES = 20;

    private CandidateSymbols() {
    }

    /**
     * @param text           advisory summary and details
     * @param classesInJar   binary class names (dots) contained in the vulnerable dependency
     * @return class names from the jar that the text mentions, fully qualified or by simple name
     */
    public static Set<String> mentionedClasses(String text, Collection<String> classesInJar) {
        Set<String> qualified = new LinkedHashSet<>();
        Matcher q = QUALIFIED.matcher(text);
        while (q.find()) {
            qualified.add(q.group(1));
        }
        Set<String> simpleNames = new LinkedHashSet<>();
        Matcher c = CAPITALISED.matcher(text);
        while (c.find()) {
            simpleNames.add(c.group(1).toLowerCase(Locale.ROOT));
        }
        Set<String> result = new LinkedHashSet<>();
        for (String className : classesInJar) {
            if (className.contains("$")) {
                continue; // inner and anonymous classes are reached through their outer class
            }
            String simple = className.substring(className.lastIndexOf('.') + 1).toLowerCase(Locale.ROOT);
            if (qualified.contains(className) || simpleNames.contains(simple)) {
                result.add(className);
                if (result.size() >= MAX_CANDIDATES) {
                    break;
                }
            }
        }
        return result;
    }
}
