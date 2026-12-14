package ch.admin.bj.swiyu.issuer.domain.openid;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.UUID;

public interface CachedNonceRepository extends JpaRepository<CachedNonce, UUID> {

    @Modifying
    @Query("delete from CachedNonce c where c.timestamp < :deleteTime")
    void deleteAllOlderThan(@Param("deleteTime") Instant deleteTime);

    /**
     * Stores a nonce as used, unless it is already stored.
     * <p>
     * Unlike {@code save}, this is safe when several requests use the same nonce at the same time, on one or on
     * several instances: exactly one insert stores the nonce, and the others insert nothing instead of failing
     * with a key violation.
     *
     * @param nonce     id of the nonce
     * @param timestamp creation time of the nonce, used for the cleanup of expired entries
     * @return 1 if this call stored the nonce, 0 if it was already stored
     */
    @Modifying
    @Query(value = "INSERT INTO {h-schema}nonce_cache (nonce, timestamp) VALUES (:nonce, :timestamp) ON CONFLICT (nonce) DO NOTHING",
            nativeQuery = true)
    int insertIfAbsent(@Param("nonce") UUID nonce, @Param("timestamp") Instant timestamp);

}
