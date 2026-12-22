package io.github.yashringe.reachability.domain.model;

import java.time.LocalDate;
import java.util.Objects;

/**
 * A finding a team has decided to live with for a while, for example an exception approved in a
 * risk register. It must have a reason and an end date: an acceptance never lasts forever.
 *
 * @param advisoryId  CVE or GHSA id
 * @param packageName "groupId:artifactId", or null for every package with this advisory
 * @param reference   ticket or exception id, optional
 * @param expires     last day the acceptance applies
 */
public record AcceptedRisk(String advisoryId, String packageName, String reason, String reference, LocalDate expires) {

    public AcceptedRisk {
        Objects.requireNonNull(advisoryId, "advisoryId");
        Objects.requireNonNull(expires, "expires");
        if (reason == null || reason.isBlank()) {
            throw new IllegalArgumentException("An accepted risk needs a reason: " + advisoryId);
        }
    }

    public boolean covers(Finding finding) {
        return finding.advisory().hasId(advisoryId)
                && (packageName == null || packageName.equals(finding.dependency().coordinates().packageName()));
    }

    public boolean isExpired(LocalDate today) {
        return today.isAfter(expires);
    }

    /** Days of validity left: 0 on the last day, negative once expired. */
    public long daysLeft(LocalDate today) {
        return java.time.temporal.ChronoUnit.DAYS.between(today, expires);
    }

    /** e.g. "accepted until 2027-03-31 (EXC-42): only used by the batch import". */
    public String describe() {
        return "accepted until " + expires + (reference == null || reference.isBlank() ? "" : " (" + reference + ")")
                + ": " + reason;
    }
}
