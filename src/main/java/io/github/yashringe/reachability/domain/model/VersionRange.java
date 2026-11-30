package io.github.yashringe.reachability.domain.model;

/**
 * One affected range as published by OSV: from {@code introduced} (inclusive) up to
 * {@code fixed} (exclusive) or {@code lastAffected} (inclusive). {@code introduced} "0" means
 * "from the beginning"; a range without upper bound is still unfixed.
 */
public record VersionRange(String introduced, String fixed, String lastAffected) {
}
