package ch.admin.bj.swiyu.issuer.service;

import ch.admin.bj.swiyu.issuer.common.config.ApplicationProperties;
import ch.admin.bj.swiyu.issuer.domain.openid.CachedNonce;
import ch.admin.bj.swiyu.issuer.domain.openid.CachedNonceRepository;
import ch.admin.bj.swiyu.issuer.domain.openid.credentialrequest.holderbinding.IssuerSecret;
import ch.admin.bj.swiyu.issuer.domain.openid.credentialrequest.holderbinding.IssuerSecretRepository;
import ch.admin.bj.swiyu.issuer.domain.openid.credentialrequest.holderbinding.SelfContainedNonce;
import ch.admin.bj.swiyu.issuer.dto.oid4vci.NonceResponseDto;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

class NonceServiceTest {

    private ApplicationProperties applicationProperties;
    private CachedNonceRepository cachedNonceRepository;
    private NonceService nonceService;
    private IssuerSecret nonceSecret;

    @BeforeEach
    void setUp() {
        
        applicationProperties = mock(ApplicationProperties.class);
        cachedNonceRepository = mock(CachedNonceRepository.class);
        var nonceSecretRepository = mock(IssuerSecretRepository.class);
        nonceService = new NonceService(applicationProperties, cachedNonceRepository, nonceSecretRepository);

        nonceSecret = IssuerSecret.builder().id(UUID.randomUUID()).build();
        when(nonceSecretRepository.findAll()).thenReturn(List.of(nonceSecret));
    }

    @Test
    void testCreateNonce() {
        NonceResponseDto dto = nonceService.createNonce();
        assertNotNull(dto.nonce());
    }

    @Test
    void testIsUsedNonce_withoutUsage() {
        var nonce = new SelfContainedNonce(nonceSecret);
        when(cachedNonceRepository.findById(nonce.getNonceId())).thenReturn(Optional.empty());
        assertFalse(nonceService.isUsedNonce(nonce));
    }

    @Test
    void testIsUsedNonce_withUsage() {
        var nonce = new SelfContainedNonce(nonceSecret);

        when(cachedNonceRepository.findById(nonce.getNonceId())).thenReturn(Optional.of(new CachedNonce(nonce.getNonceId(), nonce.getNonceInstant())));
        assertTrue(nonceService.isUsedNonce(nonce));
    }

    @Test
    void registerNonce_unusedNonce_returnsTrue() {
        var nonce = new SelfContainedNonce(nonceSecret);
        when(cachedNonceRepository.insertIfAbsent(nonce.getNonceId(), nonce.getNonceInstant())).thenReturn(1);

        assertTrue(nonceService.registerNonce(nonce));
        verify(cachedNonceRepository).insertIfAbsent(nonce.getNonceId(), nonce.getNonceInstant());
    }

    @Test
    void registerNonce_nonceAlreadyUsed_returnsFalse() {
        var nonce = new SelfContainedNonce(nonceSecret);
        when(cachedNonceRepository.insertIfAbsent(nonce.getNonceId(), nonce.getNonceInstant())).thenReturn(0);

        assertFalse(nonceService.registerNonce(nonce));
    }

    @Test
    void invalidateSelfContainedNonce_unusedNonces_registersEachDistinctNonceOnce() {
        var sharedNonce = new SelfContainedNonce(nonceSecret);
        var otherNonce = new SelfContainedNonce(nonceSecret);
        when(cachedNonceRepository.insertIfAbsent(any(UUID.class), any(Instant.class))).thenReturn(1);

        assertTrue(nonceService.invalidateSelfContainedNonce(List.of(sharedNonce, sharedNonce, otherNonce)));
        verify(cachedNonceRepository).insertIfAbsent(sharedNonce.getNonceId(), sharedNonce.getNonceInstant());
        verify(cachedNonceRepository).insertIfAbsent(otherNonce.getNonceId(), otherNonce.getNonceInstant());
        verifyNoMoreInteractions(cachedNonceRepository);
    }

    @Test
    void invalidateSelfContainedNonce_oneNonceAlreadyUsed_returnsFalse() {
        var usedNonce = new SelfContainedNonce(nonceSecret);
        var otherNonce = new SelfContainedNonce(nonceSecret);
        when(cachedNonceRepository.insertIfAbsent(usedNonce.getNonceId(), usedNonce.getNonceInstant())).thenReturn(0);

        assertFalse(nonceService.invalidateSelfContainedNonce(List.of(usedNonce, otherNonce)));
    }

    @Test
    void invalidateSelfContainedNonce_noNonces_returnsTrue() {
        assertTrue(nonceService.invalidateSelfContainedNonce(List.of()));
        verifyNoInteractions(cachedNonceRepository);
    }

    @Test
    void testCleanNonceCache() {
        when(applicationProperties.getNonceLifetimeSeconds()).thenReturn(60);
        nonceService.cleanNonceCache();
        verify(cachedNonceRepository).deleteAllOlderThan(any(Instant.class));
    }

    @Test
    void isValidSelfContainedNonce_shouldReturnTrue_andStoreNonce_whenValid() {
        when(applicationProperties.getNonceLifetimeSeconds()).thenReturn(60);

        var nonce = new SelfContainedNonce(nonceSecret);

        when(cachedNonceRepository.insertIfAbsent(nonce.getNonceId(), nonce.getNonceInstant()))
                .thenReturn(1);

        boolean result = nonceService.isValidSelfContainedNonce(nonce.getNonce());

        assertTrue(result);
        verify(cachedNonceRepository).insertIfAbsent(nonce.getNonceId(), nonce.getNonceInstant());
    }

    @Test
    void isValidSelfContainedNonce_shouldReturnFalse_whenNonceAlreadyUsed() {
        when(applicationProperties.getNonceLifetimeSeconds()).thenReturn(60);

        var nonce = new SelfContainedNonce(nonceSecret);

        when(cachedNonceRepository.insertIfAbsent(nonce.getNonceId(), nonce.getNonceInstant()))
                .thenReturn(0);

        boolean result = nonceService.isValidSelfContainedNonce(nonce.getNonce());

        assertFalse(result);
    }

    @Test
    void isValidSelfContainedNonce_shouldReturnFalse_whenNonceInvalid() {
        when(applicationProperties.getNonceLifetimeSeconds()).thenReturn(60);

        String invalidNonce = "invalid::nonce::format";

        boolean result = nonceService.isValidSelfContainedNonce(invalidNonce);

        assertFalse(result);
        verifyNoInteractions(cachedNonceRepository);
    }
}