package ch.admin.bj.swiyu.issuer.domain.credentialoffer;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Access to the {@link StatusListPublication} records.
 *
 * <p>The statements are native SQL on purpose: they must be atomic single-row updates evaluated against the current
 * database state and the database clock (lease expiry), independent of what the persistence context holds.
 * {@code {h-schema}} resolves to the configured default schema.</p>
 */
@Repository
public interface StatusListPublicationRepository extends JpaRepository<StatusListPublication, UUID> {

    /**
     * Increments the content version of the given status list, creating the publication record if it does not exist
     * yet (e.g. for status lists created before publication records were introduced).
     *
     * @param statusListId id of the changed status list
     */
    @Modifying
    @Query(value = """
            INSERT INTO {h-schema}status_list_publication (status_list_id, content_version, published_version)
            VALUES (:statusListId, 1, 0)
            ON CONFLICT (status_list_id)
            DO UPDATE SET content_version = status_list_publication.content_version + 1
            """, nativeQuery = true)
    void incrementContentVersion(@Param("statusListId") UUID statusListId);

    /**
     * Acquires the publication lock of the given status list if it is free or its lease has expired.
     *
     * @param statusListId id of the status list
     * @param owner        random token identifying the upload that takes the lock
     * @param leaseMillis  duration of the lease in milliseconds
     * @return {@code 1} if the lock was acquired, {@code 0} otherwise
     */
    @Modifying
    @Query(value = """
            UPDATE {h-schema}status_list_publication
            SET lock_owner = :owner,
                locked_until = clock_timestamp() + (:leaseMillis * INTERVAL '1 millisecond')
            WHERE status_list_id = :statusListId
              AND (lock_owner IS NULL OR locked_until < clock_timestamp())
            """, nativeQuery = true)
    int tryLock(@Param("statusListId") UUID statusListId,
                @Param("owner") UUID owner,
                @Param("leaseMillis") long leaseMillis);

    /**
     * Records a successful upload and releases the lock, but only if {@code owner} still holds it.
     *
     * @param statusListId     id of the status list
     * @param owner            token used when acquiring the lock
     * @param publishedVersion content version that has been uploaded
     * @return {@code 1} if recorded, {@code 0} if the lock has been taken over by another upload in the meantime
     */
    @Modifying
    @Query(value = """
            UPDATE {h-schema}status_list_publication
            SET published_version = GREATEST(published_version, :publishedVersion),
                lock_owner = NULL,
                locked_until = NULL
            WHERE status_list_id = :statusListId
              AND lock_owner = :owner
            """, nativeQuery = true)
    int completeAndUnlock(@Param("statusListId") UUID statusListId,
                          @Param("owner") UUID owner,
                          @Param("publishedVersion") long publishedVersion);

    /**
     * Releases the lock without recording a publication, but only if {@code owner} still holds it.
     *
     * @param statusListId id of the status list
     * @param owner        token used when acquiring the lock
     * @return {@code 1} if released, {@code 0} if the lock has been taken over by another upload in the meantime
     */
    @Modifying
    @Query(value = """
            UPDATE {h-schema}status_list_publication
            SET lock_owner = NULL,
                locked_until = NULL
            WHERE status_list_id = :statusListId
              AND lock_owner = :owner
            """, nativeQuery = true)
    int unlock(@Param("statusListId") UUID statusListId, @Param("owner") UUID owner);

    /**
     * Reads the current publication record directly from the database.
     *
     * @param statusListId id of the status list
     * @return the content and published version, if a publication record exists
     */
    @Query(value = """
            SELECT content_version AS "contentVersion", published_version AS "publishedVersion"
            FROM {h-schema}status_list_publication
            WHERE status_list_id = :statusListId
            """, nativeQuery = true)
    Optional<PublicationVersions> findVersions(@Param("statusListId") UUID statusListId);

    /**
     * @return ids of all status lists with unpublished changes whose publication lock is currently free
     */
    @Query(value = """
            SELECT status_list_id
            FROM {h-schema}status_list_publication
            WHERE content_version > published_version
              AND (lock_owner IS NULL OR locked_until < clock_timestamp())
            """, nativeQuery = true)
    List<UUID> findPendingAndUnlockedStatusListIds();

    /**
     * Content and published version of a status list, read in a single statement.
     */
    interface PublicationVersions {
        long getContentVersion();

        long getPublishedVersion();

        default boolean isPublicationPending() {
            return getContentVersion() > getPublishedVersion();
        }
    }
}
