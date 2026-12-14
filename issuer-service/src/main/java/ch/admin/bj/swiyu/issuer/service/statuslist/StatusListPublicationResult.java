package ch.admin.bj.swiyu.issuer.service.statuslist;

import java.util.Set;
import java.util.UUID;

/**
 * Result of publishing status lists to the status registry.
 *
 * @param pendingStatusListIds status lists whose latest content has not been published; they are retried by the
 *                             status list publication job
 */
public record StatusListPublicationResult(Set<UUID> pendingStatusListIds) {

    public StatusListPublicationResult {
        pendingStatusListIds = Set.copyOf(pendingStatusListIds);
    }

    /**
     * @return a result without pending status lists
     */
    public static StatusListPublicationResult completed() {
        return new StatusListPublicationResult(Set.of());
    }

    /**
     * @return {@code true} if at least one status list is still pending publication
     */
    public boolean isPending() {
        return !pendingStatusListIds.isEmpty();
    }
}
