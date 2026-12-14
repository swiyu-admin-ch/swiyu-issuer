package ch.admin.bj.swiyu.issuer.oid4vci.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.cache.CacheManager;
import org.springframework.scheduling.annotation.ScheduledAnnotationBeanPostProcessor;
import org.springframework.scheduling.config.TaskManagementConfigUtils;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.testcontainers.junit.jupiter.Testcontainers;

import ch.admin.bj.swiyu.issuer.PostgreSQLContainerInitializer;
import ch.admin.bj.swiyu.issuer.common.config.ApplicationProperties;
import ch.admin.bj.swiyu.issuer.common.config.CacheConfig;
import ch.admin.bj.swiyu.issuer.domain.openid.CachedNonceRepository;
import ch.admin.bj.swiyu.issuer.domain.openid.credentialrequest.holderbinding.SelfContainedNonce;
import ch.admin.bj.swiyu.issuer.service.NonceService;


@SpringBootTest
@Testcontainers
@ActiveProfiles("test")
@ContextConfiguration(initializers = PostgreSQLContainerInitializer.class)
class NonceServiceIT {
    @Autowired
    private ApplicationProperties applicationProperties;

    @Autowired
    private NonceService service;

    @Autowired
    private CachedNonceRepository cachedNonceRepository;

    @Autowired
    private CacheManager cacheManager;

    /**
     * Prevents {@link NonceService#cleanNonceCache()} from being scheduled in the
     * background while this test invokes nonce cleanup explicitly.
     */
    @MockitoBean(name = TaskManagementConfigUtils.SCHEDULED_ANNOTATION_PROCESSOR_BEAN_NAME)
    private ScheduledAnnotationBeanPostProcessor scheduledAnnotationBeanPostProcessor;

    /**
     * The PostgreSQL Testcontainer is shared across all integration tests, so leftover
     * {@code cached_nonce} rows from earlier tests would otherwise leak in here and make
     * the assertions on {@code isUsedNonce} non-deterministic. The {@code IssuerSecret}
     * cache is also reset so that a stale secret from a previous test context does not
     * make the nonce signature verification flaky.
     */
    @BeforeEach
    void cleanState() {
        cachedNonceRepository.deleteAll();
        var issuerSecretCache = cacheManager.getCache(CacheConfig.ISSUER_SECRET_CACHE);
        if (issuerSecretCache != null) {
            issuerSecretCache.clear();
        }
    }

    @Test
    void testCachedNonce() {
        var lifetime = applicationProperties.getNonceLifetimeSeconds();
        var nonceDto = service.createNonce();
        var nonce = new SelfContainedNonce(nonceDto.nonce());
        var secret = service.getNonceSecret();
        assertTrue(nonce.isValid(lifetime, secret));
        assertFalse(service.isUsedNonce(nonce));
        service.registerNonce(nonce);
        assertTrue(service.isUsedNonce(nonce));

        var expiredPreNonce = UUID.randomUUID() + "::" + Instant.now().minus(lifetime + 5, ChronoUnit.SECONDS);
        var expiredNonce = new SelfContainedNonce(expiredPreNonce + "::" + SelfContainedNonce.createSignature(expiredPreNonce, secret));
        assertFalse(expiredNonce.isValid(lifetime, secret));
        assertFalse(service.isUsedNonce(expiredNonce));
        service.registerNonce(expiredNonce);
        assertTrue(service.isUsedNonce(expiredNonce));

        // After clearing the cache the expired nonce should be removed, as it is not valid in any check
        service.cleanNonceCache();
        assertTrue(service.isUsedNonce(nonce));
        assertFalse(service.isUsedNonce(expiredNonce));
    }

    /**
     * Credential requests that use the same nonce at the same moment, possibly on different instances, must not
     * fail with a database key violation (HTTP 500). Exactly one registration succeeds and all others report the
     * nonce as already used, which the caller turns into an {@code invalid_nonce} error.
     */
    @Test
    void givenSameNonce_whenRegisteredConcurrently_thenExactlyOneRegistrationSucceeds() throws Exception {
        var nonce = new SelfContainedNonce(service.createNonce().nonce());

        var successes = countSuccessfulConcurrentCalls(() -> service.registerNonce(nonce));

        assertEquals(1, successes);
        assertTrue(service.isUsedNonce(nonce));
    }

    /**
     * Same as {@link #givenSameNonce_whenRegisteredConcurrently_thenExactlyOneRegistrationSucceeds()} for the
     * DPoP nonce check, which validates and registers the nonce in one step.
     */
    @Test
    void givenSameNonce_whenValidatedConcurrently_thenExactlyOneValidationSucceeds() throws Exception {
        var nonce = service.createNonce().nonce();

        var successes = countSuccessfulConcurrentCalls(() -> service.isValidSelfContainedNonce(nonce));

        assertEquals(1, successes);
    }

    /**
     * Proofs of a batch request may share one nonce. Registering such a batch succeeds once, and registering any
     * of its nonces again is rejected.
     */
    @Test
    void givenBatchWithSharedNonce_whenInvalidatedTwice_thenSecondInvalidationFails() {
        var sharedNonce = new SelfContainedNonce(service.createNonce().nonce());
        var otherNonce = new SelfContainedNonce(service.createNonce().nonce());

        assertTrue(service.invalidateSelfContainedNonce(List.of(sharedNonce, sharedNonce, otherNonce)));
        assertTrue(service.isUsedNonce(sharedNonce));
        assertTrue(service.isUsedNonce(otherNonce));

        assertFalse(service.invalidateSelfContainedNonce(List.of(otherNonce)));
    }

    /**
     * Runs the call on several threads at the same moment and counts how many returned true.
     * Any exception thrown by a call fails the test.
     */
    private long countSuccessfulConcurrentCalls(Callable<Boolean> call) throws Exception {
        int threads = 8;
        var start = new CountDownLatch(1);
        try (ExecutorService executor = Executors.newFixedThreadPool(threads)) {
            List<Future<Boolean>> results = new ArrayList<>();
            for (int i = 0; i < threads; i++) {
                results.add(executor.submit(() -> {
                    start.await();
                    return call.call();
                }));
            }
            start.countDown();

            long successes = 0;
            for (Future<Boolean> result : results) {
                if (Boolean.TRUE.equals(result.get(30, TimeUnit.SECONDS))) {
                    successes++;
                }
            }
            return successes;
        }
    }
}
