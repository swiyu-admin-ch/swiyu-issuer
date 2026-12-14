package ch.admin.bj.swiyu.issuer.domain.callback;

import jakarta.persistence.LockModeType;
import jakarta.persistence.QueryHint;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.jpa.repository.QueryHints;
import org.springframework.lang.NonNull;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface CallbackEventRepository extends JpaRepository<CallbackEvent, UUID> {

    /**
     * Returns the ids of all pending callback events, oldest first, so that they can be delivered in the order they
     * occurred. The rows are not locked; each event is locked individually when it is delivered.
     */
    @Query("SELECT e.id FROM CallbackEvent e ORDER BY e.timestamp ASC, e.id ASC")
    @NonNull
    List<UUID> findAllIdsOrderByTimestamp();

    /**
     * Fetches a callback event with a pessimistic write lock that is held until the surrounding transaction ends.
     * <p>
     * Rows locked by another transaction are skipped instead of waited for
     * (<a href="https://docs.jboss.org/hibernate/orm/7.0/userguide/html_single/Hibernate_User_Guide.html#locking-LockMode">UPGRADE_SKIPLOCKED</a>),
     * so the result is empty both if the event no longer exists and if another transaction, for example another
     * instance delivering the same event, currently holds its lock.
     */
    @Query("SELECT e FROM CallbackEvent e WHERE e.id = :id")
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @QueryHints(@QueryHint(name = "jakarta.persistence.lock.timeout", value = "-2"))
    Optional<CallbackEvent> findByIdForUpdateSkipLocked(UUID id);

    /**
     * Fetch all records with a timestamp before the provided instant.
     * @param timestamp
     * @return
     */
    @NonNull
    List<CallbackEvent> findAllByTimestampBefore(Instant timestamp);
}
