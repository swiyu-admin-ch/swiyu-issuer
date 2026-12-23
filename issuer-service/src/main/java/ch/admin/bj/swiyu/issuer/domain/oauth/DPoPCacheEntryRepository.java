package ch.admin.bj.swiyu.issuer.domain.oauth;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;

public interface DPoPCacheEntryRepository extends JpaRepository<DPoPCacheEntry, String> {

    @Modifying
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    @Query(value = """
            INSERT INTO dpop_cache (key, jwk_thumbprint, issued_at, expires_at)
            VALUES (:key, :jwkThumbprint, :issuedAt, :expiresAt)
            ON CONFLICT (key) DO NOTHING
            """, nativeQuery = true)
    int insertIfAbsent(@Param("key") String key,
                       @Param("jwkThumbprint") String jwkThumbprint,
                       @Param("issuedAt") Instant issuedAt,
                       @Param("expiresAt") Instant expiresAt);

    @Modifying
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    @Query(value = """
            INSERT INTO dpop_cache (key, jwk_thumbprint, issued_at, expires_at)
            VALUES (:key, :jwkThumbprint, :issuedAt, :expiresAt)
            ON CONFLICT (key) DO UPDATE SET
                jwk_thumbprint = EXCLUDED.jwk_thumbprint,
                issued_at = EXCLUDED.issued_at,
                expires_at = EXCLUDED.expires_at
            """, nativeQuery = true)
    int upsert(@Param("key") String key,
               @Param("jwkThumbprint") String jwkThumbprint,
               @Param("issuedAt") Instant issuedAt,
               @Param("expiresAt") Instant expiresAt);

    @Modifying
    @Transactional
    @Query("delete from DPoPCacheEntry c where c.key = :key")
    int deleteByCacheKey(@Param("key") String key);

    @Modifying
    @Transactional
    @Query("delete from DPoPCacheEntry")
    int deleteAllEntries();

    @Modifying
    @Transactional
    @Query("delete from DPoPCacheEntry c where c.expiresAt < :deleteTime")
    int deleteAllOlderThan(@Param("deleteTime") Instant deleteTime);

}
