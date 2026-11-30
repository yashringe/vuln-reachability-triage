package io.github.yashringe.reachability.application.service;

/** Counts model calls so one run never makes more than the configured number. */
final class ModelBudget {

    private final int limit;
    private int used;

    ModelBudget(int limit) {
        this.limit = limit;
    }

    boolean tryAcquire() {
        if (used >= limit) {
            return false;
        }
        used++;
        return true;
    }

    int used() {
        return used;
    }
}
