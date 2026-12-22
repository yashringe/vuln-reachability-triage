package io.github.yashringe.reachability.application.port;

import io.github.yashringe.reachability.domain.model.Coordinates;
import io.github.yashringe.reachability.domain.service.CallGraph;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/** Reads compiled code and builds a call graph from the application's methods. */
public interface CodeAnalyzer {

    /**
     * @param applicationRoots class directories or jars of the application itself (entry points)
     * @param dependencyJars   jars of the dependencies, in classpath order
     */
    AnalyzedCode analyze(List<Path> applicationRoots, Map<Coordinates, Path> dependencyJars) throws InputException;

    /** Holds open jars for lazy reading; close it when the analysis is done. */
    interface AnalyzedCode extends AutoCloseable {

        CallGraph callGraph();

        /** Classes and methods declared in one dependency's jar, empty if the jar was not analysed. */
        Optional<DeclaredCode> declaredIn(Coordinates dependency);

        /** False if some classes could not be read; a missing path then proves nothing. */
        boolean complete();

        /**
         * Classes (with dots) that the explored code calls or extends but that no class folder, jar
         * or the JDK provides. Filled in while the call graph is explored. If a dependency jar is
         * missing, these may be in it, and a missing path proves nothing.
         */
        Set<String> unresolvedTypes();

        List<String> warnings();

        int applicationClasses();

        @Override
        void close();
    }

    /** Class names (with dots) mapped to the names of the methods they declare. */
    record DeclaredCode(Map<String, Set<String>> methodsByClass) {

        public DeclaredCode {
            methodsByClass = Map.copyOf(methodsByClass);
        }

        public boolean declares(String className, String method) {
            Set<String> methods = methodsByClass.get(className);
            return methods != null && methods.contains(method);
        }

        public Set<String> classNames() {
            return methodsByClass.keySet();
        }

        public Set<String> methodsOf(String className) {
            return methodsByClass.getOrDefault(className, Set.of());
        }
    }
}
