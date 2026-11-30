package io.github.yashringe.reachability.domain.service;

import io.github.yashringe.reachability.domain.model.MethodRef;
import org.junit.jupiter.api.Test;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ReachabilityTest {

    static MethodRef m(String name) {
        return new MethodRef("x/" + name.toUpperCase(), name, "()V");
    }

    static CallGraph graph(List<MethodRef> entries, Map<MethodRef, List<MethodRef>> edges) {
        return new CallGraph() {
            @Override
            public Collection<MethodRef> entryPoints() {
                return entries;
            }

            @Override
            public Collection<MethodRef> callees(MethodRef method) {
                return edges.getOrDefault(method, List.of());
            }
        };
    }

    @Test
    void findsAShortestPathEvenWithCycles() {
        Map<MethodRef, List<MethodRef>> edges = new LinkedHashMap<>();
        edges.put(m("a"), List.of(m("b"), m("c")));
        edges.put(m("b"), List.of(m("d"), m("a")));
        edges.put(m("c"), List.of(m("target")));
        edges.put(m("d"), List.of(m("e")));
        edges.put(m("e"), List.of(m("target")));
        Reachability r = Reachability.explore(graph(List.of(m("a")), edges), 100);
        assertTrue(r.complete());
        assertEquals(List.of(m("a"), m("c"), m("target")), r.shortestPathTo(m("target")::equals).orElseThrow());
        assertEquals(6, r.visitedMethods());
    }

    @Test
    void anEntryPointCanBeTheTarget() {
        Reachability r = Reachability.explore(graph(List.of(m("a")), Map.of()), 10);
        assertEquals(List.of(m("a")), r.shortestPathTo(m("a")::equals).orElseThrow());
        assertTrue(r.isReachable(m("a")));
        assertFalse(r.isReachable(m("b")));
    }

    @Test
    void unreachableMethodsHaveNoPath() {
        Map<MethodRef, List<MethodRef>> edges = Map.of(m("a"), List.of(m("b")), m("x"), List.of(m("target")));
        Reachability r = Reachability.explore(graph(List.of(m("a")), edges), 10);
        assertTrue(r.shortestPathTo(m("target")::equals).isEmpty());
        assertTrue(r.complete());
    }

    @Test
    void stopsAtTheLimitAndSaysSo() {
        Map<MethodRef, List<MethodRef>> edges = Map.of(m("a"), List.of(m("b"), m("c"), m("d")));
        Reachability r = Reachability.explore(graph(List.of(m("a")), edges), 2);
        assertFalse(r.complete());
        assertEquals(2, r.visitedMethods());
        Reachability entriesOnly = Reachability.explore(graph(List.of(m("a"), m("b"), m("c")), Map.of()), 2);
        assertFalse(entriesOnly.complete());
    }

    @Test
    void rejectsANonPositiveLimit() {
        assertThrows(IllegalArgumentException.class, () -> Reachability.explore(CallGraph.empty(), 0));
        assertTrue(Reachability.explore(CallGraph.empty(), 1).complete());
    }
}
