package ch.admin.bj.swiyu.issuer.infrastructure.scheduler;

import ch.admin.bj.swiyu.issuer.service.statuslist.StatusListPublicationService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * Retries the publication of status lists whose latest changes have not reached the status registry yet, e.g. because
 * the registry rejected an upload or an instance stopped during an upload.
 *
 * <p>Runs on every instance without a global ShedLock: uploads of the same status list are already serialized by the
 * per-list publication lock, and lists locked by another instance are skipped. This way a single frozen instance cannot
 * stop the retries of the others. Every run publishes the current database state of each pending list, so the latest
 * state wins. The interval is configured via {@code application.status-list.publication-retry-interval}.</p>
 */
@Component
@Slf4j
@RequiredArgsConstructor
public class StatusListPublicationRetryScheduler {

    private final StatusListPublicationService statusListPublicationService;

    /**
     * Publishes all pending status lists which are not being uploaded right now.
     */
    @Scheduled(initialDelayString = "${application.status-list.publication-retry-interval:10000}",
            fixedDelayString = "${application.status-list.publication-retry-interval:10000}")
    public void retryPendingPublications() {
        var result = statusListPublicationService.publishPending();
        if (result.isPending()) {
            log.warn("Status lists {} are still pending publication to the status registry; retrying in the next run",
                    result.pendingStatusListIds());
        }
    }
}
