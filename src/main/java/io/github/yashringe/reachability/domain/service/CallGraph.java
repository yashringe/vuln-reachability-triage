package io.github.yashringe.reachability.domain.service;

import io.github.yashringe.reachability.domain.model.MethodRef;

import java.util.Collection;
import java.util.List;

/** A call graph that can be computed lazily: callees are only resolved for methods that get visited. */
public interface CallGraph {

    /** Methods where execution can start, in a stable order. */
    Collection<MethodRef> entryPoints();

    /** Methods that {@code method} may call, in a stable order. */
    Collection<MethodRef> callees(MethodRef method);

    static CallGraph empty() {
        return new CallGraph() {
            @Override
            public Collection<MethodRef> entryPoints() {
                return List.of();
            }

            @Override
            public Collection<MethodRef> callees(MethodRef method) {
                return List.of();
            }
        };
    }
}
