package io.github.yashringe.reachability.domain.service;

import io.github.yashringe.reachability.domain.model.MethodRef;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.SequencedSet;
import java.util.function.Predicate;

/**
 * Breadth-first exploration of a call graph from its entry points. One exploration answers all
 * advisories; because it is breadth-first, the first visited target has a shortest call path.
 */
public final class Reachability {

    private final Map<MethodRef, MethodRef> parent;
    private final SequencedSet<MethodRef> visitOrder;
    private final boolean complete;

    private Reachability(Map<MethodRef, MethodRef> parent, SequencedSet<MethodRef> visitOrder, boolean complete) {
        this.parent = parent;
        this.visitOrder = visitOrder;
        this.complete = complete;
    }

    /**
     * @param maxMethods stop after visiting this many methods; the result is then incomplete
     */
    public static Reachability explore(CallGraph graph, int maxMethods) {
        if (maxMethods < 1) {
            throw new IllegalArgumentException("maxMethods must be positive");
        }
        Map<MethodRef, MethodRef> parent = new HashMap<>();
        SequencedSet<MethodRef> visited = new LinkedHashSet<>();
        Deque<MethodRef> queue = new ArrayDeque<>();
        for (MethodRef entry : graph.entryPoints()) {
            if (visited.size() >= maxMethods) {
                return new Reachability(parent, visited, false);
            }
            if (visited.add(entry)) {
                queue.add(entry);
            }
        }
        while (!queue.isEmpty()) {
            MethodRef current = queue.poll();
            for (MethodRef callee : graph.callees(current)) {
                if (visited.contains(callee)) {
                    continue;
                }
                if (visited.size() >= maxMethods) {
                    return new Reachability(parent, visited, false);
                }
                visited.add(callee);
                parent.put(callee, current);
                queue.add(callee);
            }
        }
        return new Reachability(parent, visited, true);
    }

    /** False if the exploration stopped at its limit, so unvisited methods may still be reachable. */
    public boolean complete() {
        return complete;
    }

    public int visitedMethods() {
        return visitOrder.size();
    }

    public boolean isReachable(MethodRef method) {
        return visitOrder.contains(method);
    }

    /** A shortest path from an entry point to a method matching {@code target}, entry point first. */
    public Optional<List<MethodRef>> shortestPathTo(Predicate<MethodRef> target) {
        for (MethodRef method : visitOrder) {
            if (target.test(method)) {
                return Optional.of(pathTo(method));
            }
        }
        return Optional.empty();
    }

    private List<MethodRef> pathTo(MethodRef method) {
        List<MethodRef> path = new ArrayList<>();
        MethodRef current = method;
        while (current != null) {
            path.add(current);
            current = parent.get(current);
        }
        Collections.reverse(path);
        return List.copyOf(path);
    }
}
