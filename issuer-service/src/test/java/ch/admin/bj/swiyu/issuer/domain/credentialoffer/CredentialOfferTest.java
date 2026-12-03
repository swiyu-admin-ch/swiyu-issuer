package ch.admin.bj.swiyu.issuer.domain.credentialoffer;

import ch.admin.bj.swiyu.issuer.common.config.ApplicationProperties;
import ch.admin.bj.swiyu.issuer.common.exception.BadRequestException;
import ch.admin.bj.swiyu.issuer.domain.openid.credentialrequest.CredentialRequestClass;
import org.junit.jupiter.api.Test;
import org.mockito.MockedStatic;
import org.mockito.Mockito;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mockStatic;

class CredentialOfferTest {
    @Test
    void testBuilderAndStatusChange() {
        CredentialOffer offer = CredentialOffer.builder()
                .credentialStatus(CredentialOfferStatusType.OFFERED)
                .metadataCredentialSupportedId(List.of("id1"))
                .offerExpirationTimestamp(Instant.now().plusSeconds(10).getEpochSecond())
                .build();

        assertEquals(CredentialOfferStatusType.OFFERED, offer.getCredentialStatus());
        offer.setCredentialOfferStatusJustForTestUsage(CredentialOfferStatusType.EXPIRED);
        assertEquals(CredentialOfferStatusType.EXPIRED, offer.getCredentialStatus());
    }

    @Test
    void testHasExpirationTimeStampPassed() {
        CredentialOffer offer = CredentialOffer.builder()
                .offerExpirationTimestamp(Instant.now().minusSeconds(10).getEpochSecond())
                .build();
        assertTrue(offer.hasExpirationTimeStampPassed());
    }

    @Test
    void testHasUnprocessedExpiration() {
        var expiredOffer = CredentialOffer.builder()
                .credentialStatus(CredentialOfferStatusType.DEFERRED)
                .offerExpirationTimestamp(Instant.now().minusSeconds(10).getEpochSecond())
                .build();
        assertTrue(expiredOffer.hasUnprocessedExpiration());

        var terminatedOffer = CredentialOffer.builder()
                .credentialStatus(CredentialOfferStatusType.EXPIRED)
                .offerExpirationTimestamp(Instant.now().minusSeconds(10).getEpochSecond())
                .build();
        assertFalse(terminatedOffer.hasUnprocessedExpiration());

        var validOffer = CredentialOffer.builder()
                .credentialStatus(CredentialOfferStatusType.DEFERRED)
                .offerExpirationTimestamp(Instant.now().plusSeconds(10).getEpochSecond())
                .build();
        assertFalse(validOffer.hasUnprocessedExpiration());
    }

    @Test
    void testIsReadyOffer() {
        var readyOffer = CredentialOffer.builder()
                .credentialStatus(CredentialOfferStatusType.READY)
                .build();
        var deferredOffer = CredentialOffer.builder()
                .credentialStatus(CredentialOfferStatusType.DEFERRED)
                .build();

        assertTrue(readyOffer.isReadyOffer());
        assertFalse(deferredOffer.isReadyOffer());
    }

    @Test
    void testReadOfferDataStringAndMap() {
        String jwt = "jwt-data";
        Map<String, Object> result = CredentialOffer.readOfferData(jwt, false);
        assertEquals("jwt-data", result.get("data"));
        assertEquals("jwt", result.get("data_integrity"));

        Map<String, Object> inputMap = Map.of("key", "value");
        Map<String, Object> resultMap = CredentialOffer.readOfferData(inputMap, false);
        assertTrue(resultMap.get("data").toString().contains("key"));
    }

    @Test
    void testReadOfferDataUnsupportedType() {
        assertThrows(BadRequestException.class, () -> CredentialOffer.readOfferData(123, false));
    }


    @Test
    void testSetDeferred_Data_withDefaultValue() {
        var transactionId = UUID.randomUUID();
        var credentialRequest = new CredentialRequestClass();
        var holderPublicKeys = List.of("publicKey1", "publicKey2");
        var keyAttestationJwts = List.of("attestation1", "attestation2");
        var clientAgentInfo = new ClientAgentInfo("addr", "agent", "lang", "enc");
        var applicationProperties = Mockito.mock(ApplicationProperties.class);
        Mockito.when(applicationProperties.getDeferredOfferValiditySeconds()).thenReturn(99);

        CredentialOffer offer = CredentialOffer.builder()
                .metadataCredentialSupportedId(List.of("supportedId"))
                .offerData(Map.of("data", "test"))
                .offerExpirationTimestamp(Instant.now().plusSeconds(1000).getEpochSecond())
                .credentialStatus(CredentialOfferStatusType.OFFERED)
                .deferredOfferValiditySeconds(null)
                .build();

        CredentialManagement mgmt = CredentialManagement.builder()
                .accessToken(UUID.randomUUID())
                .accessTokenExpirationTimestamp(Instant.now().plusSeconds(600).getEpochSecond())
                .credentialOffers(Set.of(offer))
                .build();

        offer.setCredentialManagement(mgmt);

        String instantExpected = "2025-01-01T00:00:00.00Z";
        Clock clock = Clock.fixed(Instant.parse(instantExpected), ZoneId.of("UTC"));
        Instant instant = Instant.now(clock);

        try (MockedStatic<Instant> mockedStatic = mockStatic(Instant.class, Mockito.CALLS_REAL_METHODS)) {
            mockedStatic.when(Instant::now).thenReturn(instant);

            offer.initializeDeferredState(transactionId, credentialRequest, holderPublicKeys, keyAttestationJwts, clientAgentInfo, applicationProperties);
            assertEquals(transactionId, offer.getTransactionId());
            assertEquals(credentialRequest, offer.getCredentialRequest());
            assertEquals(holderPublicKeys, offer.getHolderJWKs());
            assertEquals(clientAgentInfo, offer.getClientAgentInfo());
            assertEquals(keyAttestationJwts, offer.getKeyAttestations());
            assertEquals(Instant.now().plusSeconds(99L).getEpochSecond(), offer.getOfferExpirationTimestamp());
        }
    }

    @Test
    void testSetDeferred_Data_withDynamicValue() {
        var transactionId = UUID.randomUUID();
        var credentialRequest = new CredentialRequestClass();
        var holderPublicKeys = List.of("publicKey1", "publicKey2");
        var keyAttestationJwts = List.of("attestation1", "attestation2");
        var clientAgentInfo = new ClientAgentInfo("addr", "agent", "lang", "enc");
        var applicationProperties = Mockito.mock(ApplicationProperties.class);
        Mockito.when(applicationProperties.getDeferredOfferValiditySeconds()).thenReturn(99);

        CredentialOffer offer = CredentialOffer.builder()
                .metadataCredentialSupportedId(List.of("supportedId"))
                .offerData(Map.of("data", "test"))
                .offerExpirationTimestamp(Instant.now().plusSeconds(1000).getEpochSecond())
                .credentialStatus(CredentialOfferStatusType.OFFERED)
                .deferredOfferValiditySeconds(10)
                .build();

        CredentialManagement mgmt = CredentialManagement.builder()
                .accessToken(UUID.randomUUID())
                .accessTokenExpirationTimestamp(Instant.now().plusSeconds(600).getEpochSecond())
                .credentialOffers(Set.of(offer))
                .build();

        offer.setCredentialManagement(mgmt);

        String instantExpected = "2025-01-01T00:00:00Z";
        Clock clock = Clock.fixed(Instant.parse(instantExpected), ZoneId.of("UTC"));
        Instant instant = Instant.now(clock);

        try (MockedStatic<Instant> mockedStatic = mockStatic(Instant.class, Mockito.CALLS_REAL_METHODS)) {
            mockedStatic.when(Instant::now).thenReturn(instant);

            offer.initializeDeferredState(transactionId, credentialRequest, holderPublicKeys, keyAttestationJwts, clientAgentInfo, applicationProperties);
            assertEquals(Instant.now().plusSeconds(10L).getEpochSecond(), offer.getOfferExpirationTimestamp());
        }
    }

    @Test
    void testGetConfigurationOverrideReturnsDefaultIfNull() {
        CredentialOffer offer = CredentialOffer.builder().build();
        assertNotNull(offer.getConfigurationOverride());
    }
}