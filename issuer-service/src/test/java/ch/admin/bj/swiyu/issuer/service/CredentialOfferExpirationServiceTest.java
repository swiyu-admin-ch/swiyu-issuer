package ch.admin.bj.swiyu.issuer.service;

import ch.admin.bj.swiyu.issuer.domain.credentialoffer.CredentialOffer;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.CredentialOfferStatusType;
import ch.admin.bj.swiyu.issuer.service.persistence.CredentialPersistenceService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;

import java.time.Instant;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class CredentialOfferExpirationServiceTest {

    private static final long PAST = Instant.now().minusSeconds(300).getEpochSecond();
    private static final long FUTURE = Instant.now().plusSeconds(300).getEpochSecond();

    @Mock
    private CredentialPersistenceService persistenceService;

    @Mock
    private CredentialStateService stateService;

    private CredentialOfferExpirationService expirationService;

    private AutoCloseable mocks;

    @BeforeEach
    void setUp() {
        mocks = MockitoAnnotations.openMocks(this);
        expirationService = new CredentialOfferExpirationService(persistenceService, stateService);
    }

    @AfterEach
    void tearDown() throws Exception {
        if (mocks != null) {
            mocks.close();
        }
    }

    /**
     * Happy path: an offer in an expirable state whose expiration timestamp has passed is expired.
     */
    @Test
    void expireOffer_shouldExpireExpiredOffer() {
        var offerId = UUID.randomUUID();
        var offer = offer(offerId, CredentialOfferStatusType.OFFERED, PAST);
        when(persistenceService.findCredentialOfferByIdForUpdate(offerId)).thenReturn(offer);

        var expired = expirationService.expireOffer(offerId);

        assertTrue(expired);
        verify(stateService, times(1)).expireOfferAndPublish(offer);
    }

    /**
     * An offer which already reached a terminal state (e.g. issued) must not be expired again.
     */
    @Test
    void expireOffer_shouldSkipOfferInNonExpirableState() {
        var offerId = UUID.randomUUID();
        var offer = offer(offerId, CredentialOfferStatusType.ISSUED, PAST);
        when(persistenceService.findCredentialOfferByIdForUpdate(offerId)).thenReturn(offer);

        var expired = expirationService.expireOffer(offerId);

        assertFalse(expired);
        verify(stateService, never()).expireOfferAndPublish(any());
    }

    /**
     * An offer whose expiration timestamp was extended (e.g. by the deferred flow) must not be expired.
     */
    @Test
    void expireOffer_shouldSkipOfferWithoutPassedExpirationTimestamp() {
        var offerId = UUID.randomUUID();
        var offer = offer(offerId, CredentialOfferStatusType.OFFERED, FUTURE);
        when(persistenceService.findCredentialOfferByIdForUpdate(offerId)).thenReturn(offer);

        var expired = expirationService.expireOffer(offerId);

        assertFalse(expired);
        verify(stateService, never()).expireOfferAndPublish(any());
    }

    /**
     * INIT offers are not terminally issued and must be expirable as well.
     */
    @Test
    void expireOffer_shouldExpireInitOffer() {
        var offerId = UUID.randomUUID();
        var offer = offer(offerId, CredentialOfferStatusType.INIT, PAST);
        when(persistenceService.findCredentialOfferByIdForUpdate(offerId)).thenReturn(offer);

        var expired = expirationService.expireOffer(offerId);

        assertTrue(expired);
        verify(stateService, times(1)).expireOfferAndPublish(offer);
    }

    /**
     * Every non-terminal offer with a passed expiration timestamp is expired within the caller's transaction.
     */
    @ParameterizedTest
    @EnumSource(value = CredentialOfferStatusType.class,
            names = {"INIT", "OFFERED", "IN_PROGRESS", "DEFERRED", "READY", "REQUESTED"})
    void expireCredentialOfferIfExpired_withExpiredNonTerminalOffer_expires(CredentialOfferStatusType status) {
        var offer = offer(UUID.randomUUID(), status, PAST);

        var result = expirationService.expireCredentialOfferIfExpired(offer);

        assertSame(offer, result);
        verify(stateService, times(1)).expireOfferAndPublish(offer);
    }

    /**
     * Terminal offers must never be expired again, even when their timestamp is in the past.
     */
    @ParameterizedTest
    @EnumSource(value = CredentialOfferStatusType.class, names = {"EXPIRED", "CANCELLED", "ISSUED"})
    void expireCredentialOfferIfExpired_withTerminalOffer_doesNotExpire(CredentialOfferStatusType status) {
        var offer = offer(UUID.randomUUID(), status, PAST);

        var result = expirationService.expireCredentialOfferIfExpired(offer);

        assertSame(offer, result);
        verify(stateService, never()).expireOfferAndPublish(any());
    }

    /**
     * An offer whose expiration is still in the future is returned untouched.
     */
    @Test
    void expireCredentialOfferIfExpired_withFutureExpiration_doesNotExpire() {
        var offer = offer(UUID.randomUUID(), CredentialOfferStatusType.DEFERRED, FUTURE);

        var result = expirationService.expireCredentialOfferIfExpired(offer);

        assertSame(offer, result);
        verify(stateService, never()).expireOfferAndPublish(any());
    }

    private CredentialOffer offer(UUID offerId, CredentialOfferStatusType status, long expirationEpoch) {
        return CredentialOffer.builder()
                .id(offerId)
                .credentialStatus(status)
                .offerExpirationTimestamp(expirationEpoch)
                .build();
    }
}
