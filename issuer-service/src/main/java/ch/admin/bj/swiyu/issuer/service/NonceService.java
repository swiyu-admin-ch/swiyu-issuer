package ch.admin.bj.swiyu.issuer.service;

import ch.admin.bj.swiyu.issuer.common.config.ApplicationProperties;
import ch.admin.bj.swiyu.issuer.common.config.CacheConfig;
import ch.admin.bj.swiyu.issuer.common.exception.InvalidNonceException;
import ch.admin.bj.swiyu.issuer.domain.openid.CachedNonceRepository;
import ch.admin.bj.swiyu.issuer.domain.openid.credentialrequest.holderbinding.SelfContainedNonce;
import ch.admin.bj.swiyu.issuer.domain.openid.credentialrequest.holderbinding.IssuerSecret;
import ch.admin.bj.swiyu.issuer.domain.openid.credentialrequest.holderbinding.IssuerSecretRepository;
import ch.admin.bj.swiyu.issuer.dto.oid4vci.NonceResponseDto;
import lombok.AllArgsConstructor;

import org.springframework.cache.annotation.Cacheable;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

@Service
@AllArgsConstructor
public class NonceService {
    private final ApplicationProperties applicationProperties;
    private final CachedNonceRepository cachedNonceRepository;
    private final IssuerSecretRepository issuerSecretRepository;

    public NonceResponseDto createNonce() {
        return new NonceResponseDto(new SelfContainedNonce(getNonceSecret()).getNonce());
    }

    /**
     * Validate a given self-contained nonce in string form by parsing it and running all appropriate validations.
     * Will cache the nonce once used, so it can not be used again
     *
     * @param nonce to be validated
     * @return True if the nonce is valid and has not been used.
     */
    @Transactional
    public boolean isValidSelfContainedNonce(String nonce) {
        SelfContainedNonce selfContainedNonce;
        try {
            selfContainedNonce = new SelfContainedNonce(nonce, applicationProperties.getNonceLifetimeSeconds(), getNonceSecret());

            return saveNonceInCacheIfAbsent(selfContainedNonce);
        } catch (InvalidNonceException e) {
            return false;
        }
    }

    @Transactional(readOnly = true)
    public boolean isUsedNonce(SelfContainedNonce nonce) {
        return isNonceRegisteredInCache(nonce);
    }

    /**
     * Marks a nonce as used.
     * <p>
     * Concurrent registrations of the same nonce are resolved by the database: exactly one of them succeeds.
     *
     * @param nonce the nonce to mark as used
     * @return true if this call marked the nonce as used, false if it had already been used
     */
    @Transactional
    public boolean registerNonce(SelfContainedNonce nonce) {
        return saveNonceInCacheIfAbsent(nonce);
    }

    /**
     * Marks all nonces of a request as used, for example the nonces of the proofs of a batch credential request.
     * <p>
     * Proofs of one request may share a nonce, so each distinct nonce is registered once. Registration stops at the
     * first nonce that has already been used; the caller is expected to reject the request, which rolls back the
     * surrounding transaction.
     *
     * @param nonces the nonces to mark as used
     * @return true if every distinct nonce was marked as used by this call, false if any of them had already been used
     */
    @Transactional
    public boolean invalidateSelfContainedNonce(List<SelfContainedNonce> nonces) {
        Map<UUID, SelfContainedNonce> distinctNonces = new LinkedHashMap<>();
        nonces.forEach(nonce -> distinctNonces.putIfAbsent(nonce.getNonceId(), nonce));

        for (SelfContainedNonce nonce : distinctNonces.values()) {
            if (!saveNonceInCacheIfAbsent(nonce)) {
                return false;
            }
        }
        return true;
    }

    @Transactional
    @Scheduled(fixedRateString = "${application.nonce-lifetime-seconds}", timeUnit = TimeUnit.SECONDS)
    public void cleanNonceCache() {
        cachedNonceRepository.deleteAllOlderThan(
                Instant.now().minus(applicationProperties.getNonceLifetimeSeconds(), ChronoUnit.SECONDS));
    }

    @Cacheable(CacheConfig.ISSUER_SECRET_CACHE)
    public IssuerSecret getNonceSecret() {
        return issuerSecretRepository.findAll().getFirst();
    }

    private boolean saveNonceInCacheIfAbsent(SelfContainedNonce nonce) {
        return cachedNonceRepository.insertIfAbsent(nonce.getNonceId(), nonce.getNonceInstant()) > 0;
    }

    private boolean isNonceRegisteredInCache(SelfContainedNonce nonce) {
        return cachedNonceRepository.findById(nonce.getNonceId()).isPresent();
    }
}