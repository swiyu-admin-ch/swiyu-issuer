package ch.admin.bj.swiyu.issuer.service.statuslist;

import ch.admin.bj.swiyu.issuer.domain.credentialoffer.StatusList;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.StatusListPublicationRepository;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.StatusListRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Database side of the status list publication: content versions, published versions and the lease-based
 * publication lock of each status list.
 *
 * <p>Except for {@link #markChanged(Collection)}, every method runs in its own short transaction when called without
 * one, so that no database lock or connection is held while a status list is uploaded to the registry.</p>
 */
@Service
@RequiredArgsConstructor
public class StatusListPublicationStateService {

    private final StatusListPublicationRepository publicationRepository;
    private final StatusListRepository statusListRepository;

    /**
     * Marks the given status lists as changed by incrementing their content version. Must run in the transaction that
     * changes the status data, so that both are committed together.
     *
     * @param statusListIds ids of the changed status lists
     */
    @Transactional(propagation = Propagation.MANDATORY)
    public void markChanged(Collection<UUID> statusListIds) {
        // Fixed order keeps concurrent transactions from locking the publication rows in different orders
        statusListIds.stream()
                .distinct()
                .sorted()
                .forEach(publicationRepository::incrementContentVersion);
    }

    /**
     * Requests a new upload of the status list, even if its current content has been published already. Used when an
     * upload may have overwritten a newer upload of another instance.
     *
     * @param statusListId id of the status list
     */
    @Transactional
    public void requestRepublication(UUID statusListId) {
        publicationRepository.incrementContentVersion(statusListId);
    }

    /**
     * @param statusListId id of the status list
     * @return {@code true} if the status list has changes which have not been published yet
     */
    @Transactional(readOnly = true)
    public boolean isPublicationPending(UUID statusListId) {
        return publicationRepository.findVersions(statusListId)
                .map(StatusListPublicationRepository.PublicationVersions::isPublicationPending)
                .orElse(false);
    }

    /**
     * @return ids of all status lists with unpublished changes that are not being uploaded right now
     */
    @Transactional(readOnly = true)
    public List<UUID> findPendingStatusListIds() {
        return publicationRepository.findPendingAndUnlockedStatusListIds();
    }

    /**
     * Acquires the publication lock of the status list if it is free or its lease has expired. Does not wait.
     *
     * @param statusListId id of the status list
     * @param owner        random token identifying this upload
     * @param lease        how long the lock is valid without being completed or released
     * @return {@code true} if the lock has been acquired
     */
    @Transactional
    public boolean tryLock(UUID statusListId, UUID owner, Duration lease) {
        return publicationRepository.tryLock(statusListId, owner, lease.toMillis()) == 1;
    }

    /**
     * Loads the state to upload. The content version is read before the status data: data committed in between can
     * only be newer than the version recorded as published, which causes another upload instead of a lost change.
     *
     * @param statusListId id of the status list
     * @return the status list with its versions, or empty if there is no publication record or status list
     */
    @Transactional(readOnly = true)
    public Optional<PublicationSnapshot> loadSnapshot(UUID statusListId) {
        return publicationRepository.findVersions(statusListId)
                .flatMap(versions -> statusListRepository.findById(statusListId)
                        .map(statusList -> new PublicationSnapshot(statusList, versions.getContentVersion(),
                                versions.getPublishedVersion())));
    }

    /**
     * Records the uploaded version and releases the lock.
     *
     * @param statusListId     id of the status list
     * @param owner            token used to acquire the lock
     * @param publishedVersion the content version that has been uploaded
     * @return {@code false} if the lock has been taken over by another upload in the meantime, i.e. this upload may
     * have overwritten a newer one
     */
    @Transactional
    public boolean completeAndUnlock(UUID statusListId, UUID owner, long publishedVersion) {
        return publicationRepository.completeAndUnlock(statusListId, owner, publishedVersion) == 1;
    }

    /**
     * Releases the lock without recording an upload.
     *
     * @param statusListId id of the status list
     * @param owner        token used to acquire the lock
     * @return {@code false} if the lock has been taken over by another upload in the meantime
     */
    @Transactional
    public boolean unlock(UUID statusListId, UUID owner) {
        return publicationRepository.unlock(statusListId, owner) == 1;
    }

    /**
     * A status list together with the content version it is known to contain at least.
     *
     * @param statusList       the status list as stored in the database
     * @param contentVersion   content version read before the status data
     * @param publishedVersion highest version known to be uploaded
     */
    public record PublicationSnapshot(StatusList statusList, long contentVersion, long publishedVersion) {

        public boolean isPublicationPending() {
            return contentVersion > publishedVersion;
        }
    }
}
