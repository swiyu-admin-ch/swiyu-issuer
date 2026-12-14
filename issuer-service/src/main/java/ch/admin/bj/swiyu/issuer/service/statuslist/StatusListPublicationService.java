package ch.admin.bj.swiyu.issuer.service.statuslist;

import ch.admin.bj.swiyu.issuer.common.config.ApplicationProperties;
import ch.admin.bj.swiyu.issuer.common.config.StatusListProperties;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.UUID;

/**
 * Publishes committed status list changes to the status registry.
 *
 * <p>Uploads always send the current database state of a list ("latest state wins") and run outside of any
 * transaction that changes status data. Uploads of the same list are serialized across all instances by the lease-based
 * publication lock of {@link StatusListPublicationStateService}. A list stays pending until an upload of its latest
 * content version has been recorded; pending lists are retried by a scheduled job.</p>
 *
 * <p>If the lease of an upload expires before the upload is recorded, another instance may have uploaded a newer
 * version in the meantime, which the late upload could have overwritten. This is detected when recording the result:
 * the list is then marked for republication and published again.</p>
 *
 * <p>Must be called after the status change has been committed, never from within that transaction.</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class StatusListPublicationService {

    private static final Duration LOCK_POLL_INTERVAL = Duration.ofMillis(100);

    private final ApplicationProperties applicationProperties;
    private final StatusListProperties statusListProperties;
    private final StatusListPublicationStateService publicationStateService;
    private final StatusListPersistenceService statusListPersistenceService;

    /**
     * Publishes the given status lists, waiting up to the configured lock wait time for each list whose publication
     * lock is held by another upload.
     *
     * @param statusListIds ids of the status lists to publish
     * @return the status lists whose latest content could not be published
     */
    public StatusListPublicationResult publish(Collection<UUID> statusListIds) {
        if (applicationProperties.isAutomaticStatusListSynchronizationDisabled()) {
            log.debug("Automatic status list synchronization is disabled; not publishing status lists {}", statusListIds);
            return StatusListPublicationResult.completed();
        }
        var pending = new LinkedHashSet<UUID>();
        statusListIds.stream()
                .distinct()
                .sorted()
                .filter(statusListId -> !publishLatest(statusListId, statusListProperties.getPublicationLockWait()))
                .forEach(pending::add);
        return new StatusListPublicationResult(pending);
    }

    /**
     * Retries the publication of all pending status lists which are not being uploaded right now. Lists locked by
     * another upload are skipped without waiting.
     *
     * @return the status lists which are still pending after this run
     */
    public StatusListPublicationResult publishPending() {
        if (applicationProperties.isAutomaticStatusListSynchronizationDisabled()) {
            return StatusListPublicationResult.completed();
        }
        var pending = new LinkedHashSet<UUID>();
        publicationStateService.findPendingStatusListIds().stream()
                .filter(statusListId -> !publishLatest(statusListId, Duration.ZERO))
                .forEach(pending::add);
        return new StatusListPublicationResult(pending);
    }

    /**
     * @return {@code true} if the latest content of the list is published after this call
     */
    private boolean publishLatest(UUID statusListId, Duration lockWait) {
        var outcome = publishOnce(statusListId, lockWait);
        if (outcome == Outcome.STALE) {
            outcome = publishOnce(statusListId, lockWait);
        }
        return outcome == Outcome.PUBLISHED;
    }

    private Outcome publishOnce(UUID statusListId, Duration lockWait) {
        try {
            if (!publicationStateService.isPublicationPending(statusListId)) {
                return Outcome.PUBLISHED;
            }
            var owner = UUID.randomUUID();
            if (!acquireLock(statusListId, owner, lockWait)) {
                log.warn("Publication lock of status list {} not acquired within {}; publication stays pending",
                        statusListId, lockWait);
                return Outcome.LOCKED;
            }
            return uploadLocked(statusListId, owner);
        } catch (RuntimeException e) {
            log.error("Publication of status list {} failed; publication stays pending", statusListId, e);
            return Outcome.FAILED;
        }
    }

    private Outcome uploadLocked(UUID statusListId, UUID owner) {
        var snapshot = publicationStateService.loadSnapshot(statusListId);
        if (snapshot.isEmpty() || !snapshot.get().isPublicationPending()) {
            // Published by another upload between the check and taking the lock
            publicationStateService.unlock(statusListId, owner);
            return Outcome.PUBLISHED;
        }
        var contentVersion = snapshot.get().contentVersion();
        try {
            statusListPersistenceService.publishToRegistry(snapshot.get().statusList());
        } catch (RuntimeException e) {
            log.warn("Upload of status list {} (content version {}) failed; publication stays pending: {}",
                    statusListId, contentVersion, e.getMessage());
            if (!publicationStateService.unlock(statusListId, owner)) {
                // The failed request may still have reached the registry after the upload of another instance
                publicationStateService.requestRepublication(statusListId);
            }
            return Outcome.FAILED;
        }
        if (publicationStateService.completeAndUnlock(statusListId, owner, contentVersion)) {
            log.info("Published status list {} (content version {})", statusListId, contentVersion);
            return Outcome.PUBLISHED;
        }
        log.warn("Publication lock of status list {} expired during the upload of content version {}; "
                + "it may have overwritten a newer upload and is published again", statusListId, contentVersion);
        publicationStateService.requestRepublication(statusListId);
        return Outcome.STALE;
    }

    private boolean acquireLock(UUID statusListId, UUID owner, Duration lockWait) {
        var lease = statusListProperties.getPublicationLockLease();
        var deadline = System.nanoTime() + lockWait.toNanos();
        while (!publicationStateService.tryLock(statusListId, owner, lease)) {
            var remaining = deadline - System.nanoTime();
            if (remaining <= 0) {
                return false;
            }
            try {
                Thread.sleep(Duration.ofNanos(Math.min(remaining, LOCK_POLL_INTERVAL.toNanos())));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
        return true;
    }

    private enum Outcome {
        /**
         * The latest content is published (by this or another upload).
         */
        PUBLISHED,
        /**
         * The publication lock was held by another upload for longer than the wait time.
         */
        LOCKED,
        /**
         * The upload failed.
         */
        FAILED,
        /**
         * The upload was done after the lock had been taken over; the list has been marked for republication.
         */
        STALE
    }
}
