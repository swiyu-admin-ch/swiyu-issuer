package ch.admin.bj.swiyu.issuer.service.offer;

import ch.admin.bj.swiyu.issuer.common.config.ApplicationProperties;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.*;
import ch.admin.bj.swiyu.issuer.dto.credentialoffer.ClientAgentInfoDto;
import ch.admin.bj.swiyu.issuer.dto.credentialoffer.CredentialInfoResponseDto;
import ch.admin.bj.swiyu.issuer.dto.credentialoffer.CredentialOfferMetadataDto;
import ch.admin.bj.swiyu.issuer.dto.credentialoffer.CredentialWithDeeplinkResponseDto;
import ch.admin.bj.swiyu.issuer.dto.credentialofferstatus.CredentialStatusTypeDto;
import ch.admin.bj.swiyu.issuer.dto.credentialofferstatus.UpdateCredentialStatusRequestTypeDto;
import ch.admin.bj.swiyu.issuer.dto.credentialofferstatus.UpdateStatusResponseDto;
import org.apache.hc.core5.net.URIBuilder;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.ObjectMapper;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class CredentialOfferMapperTest {

    @Test
    void toCredentialWithDeeplinkResponseDto_mapsFieldsCorrectly() {
        var id = UUID.randomUUID();
        CredentialOffer offer = mock(CredentialOffer.class);
        CredentialManagement mgmt = mock(CredentialManagement.class);
        when(mgmt.getId()).thenReturn(id);
        when(offer.getId()).thenReturn(id);
        when(offer.getCredentialManagement()).thenReturn(mgmt);
        ApplicationProperties props = mock(ApplicationProperties.class);

        CredentialWithDeeplinkResponseDto dto = CredentialOfferMapper.toCredentialWithDeeplinkResponseDto(props, mgmt, offer);

        assertEquals(id, dto.getManagementId());
    }

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = {"numeric", "text"})
    @SuppressWarnings("unchecked")
    void toCredentialWithDeeplinkResponseDto_mapsTxCodeInputMode(String txCodeInputMode) {
        ApplicationProperties props = mock(ApplicationProperties.class);
        when(props.isSignedMetadataEnabled()).thenReturn(false);
        when(props.getExternalUrl()).thenReturn("https://issuer.example");
        when(props.getDeeplinkSchema()).thenReturn("swiyu");

        CredentialManagement mgmt = CredentialManagement.builder()
                .id(UUID.randomUUID())
                .build();
        CredentialOffer offer = CredentialOffer.builder()
                .credentialManagement(mgmt)
                .txCode("123456")
                .txCodeDescription("Sent by SMS")
                .txCodeInputMode(txCodeInputMode)
                .build();

        CredentialWithDeeplinkResponseDto dto = CredentialOfferMapper.toCredentialWithDeeplinkResponseDto(props, mgmt, offer);

        var deeplink = assertDoesNotThrow(() -> new URIBuilder(dto.getOfferDeeplink()));
        var offerJson = assertDoesNotThrow(() -> new ObjectMapper().readValue(
                deeplink.getQueryParams().getFirst().getValue(), Map.class));
        var preAuthGrant = (Map<String, Object>) ((Map<String, Object>) offerJson.get("grants"))
                .get("urn:ietf:params:oauth:grant-type:pre-authorized_code");
        var txCode = (Map<String, Object>) preAuthGrant.get("tx_code");

        assertEquals(txCodeInputMode == null ? "numeric" : txCodeInputMode, txCode.get("input_mode"),
                "input_mode must be part of tx_code and fall back to numeric when not stored");
    }

    @Test
    void toCredentialInfoResponseDto_mapsAllFields() {
        ApplicationProperties props = mock(ApplicationProperties.class);
        CredentialManagement mgmt = CredentialManagement.builder()
                .id(UUID.randomUUID())
                .build();
        CredentialOfferMetadata credentialOfferMetadata = CredentialOfferMetadata.builder()
                .deferred(false)
                .build();
        CredentialOffer offer = getCredentialOffer(credentialOfferMetadata, mgmt);

        CredentialInfoResponseDto dto = CredentialOfferMapper.toCredentialInfoResponseDto(offer, props);

        assertEquals(CredentialStatusTypeDto.OFFERED, dto.credentialStatus());
        assertEquals(List.of("id1"), dto.metadataCredentialSupportedId());
        assertEquals(List.of("jwk1", "jwk2"), dto.holderJWKs());
        assertNotNull(dto.clientAgentInfo());
        assertEquals("ip", dto.clientAgentInfo().remoteAddr());

        assertEquals(false, dto.credentialMetadata().deferred());
    }

    @ParameterizedTest
    @NullSource
    @ValueSource(booleans = {true, false})
    void toCredentialInfoResponseDto_deferred(Boolean deferred) {
        ApplicationProperties props = mock(ApplicationProperties.class);
        CredentialManagement mgmt = CredentialManagement.builder()
                .id(UUID.randomUUID())
                .build();

        CredentialOfferMetadata credentialOfferMetadata = CredentialOfferMetadata.builder()
                .deferred(deferred)
                .build();

        CredentialOffer offer = getCredentialOffer(credentialOfferMetadata, mgmt);

        CredentialInfoResponseDto dto = CredentialOfferMapper.toCredentialInfoResponseDto(offer, props);

        assertEquals(deferred, dto.credentialMetadata().deferred());
    }

    @Test
    void toClientAgentInfoDto_returnsNullIfInputNull() {
        assertNull(CredentialOfferMapper.toClientAgentInfoDto(null));
    }

    @Test
    void toClientAgentInfoDto_mapsFields() {
        ClientAgentInfo info = new ClientAgentInfo("ip", "ua", "lang", "enc");
        ClientAgentInfoDto dto = CredentialOfferMapper.toClientAgentInfoDto(info);

        assertEquals("ip", dto.remoteAddr());
        assertEquals("ua", dto.userAgent());
        assertEquals("lang", dto.acceptLanguage());
        assertEquals("enc", dto.acceptEncoding());
    }

    @Test
    void toCredentialWithDeeplinkResponseDto_returnsDataIfPresent() {
        CredentialOffer offer = mock(CredentialOffer.class);
        when(offer.getOfferData()).thenReturn(Map.of("data", "value"));
        Object result = CredentialOfferMapper.toCredentialWithDeeplinkResponseDto(offer);
        assertEquals("value", result);
    }

    @Test
    void toCredentialWithDeeplinkResponseDto_returnsOfferDataIfNoDataKey() {
        CredentialOffer offer = mock(CredentialOffer.class);
        Map<String, Object> offerData = Map.of("other", "value");
        when(offer.getOfferData()).thenReturn(offerData);
        Object result = CredentialOfferMapper.toCredentialWithDeeplinkResponseDto(offer);
        assertEquals(offerData, result);
    }

    @Test
    void toUpdateStatusResponseDto_mapsFields() {
        var id = UUID.randomUUID();
        CredentialOffer offer = mock(CredentialOffer.class);
        when(offer.getId()).thenReturn(id);
        when(offer.getCredentialStatus()).thenReturn(CredentialOfferStatusType.ISSUED);

        UpdateStatusResponseDto dto = CredentialOfferMapper.toUpdateStatusResponseDto(offer);

        assertEquals(id, dto.getId());
        assertEquals(CredentialStatusTypeDto.ISSUED, dto.getCredentialStatus());
    }

    @Test
    void toCredentialStatusType_fromDto() {
        assertEquals(CredentialOfferStatusType.OFFERED, CredentialOfferMapper.toCredentialStatusType(CredentialStatusTypeDto.OFFERED));
        assertNull(null);
    }

    @Test
    void toCredentialStatusType_fromUpdateRequestDto() {
        assertEquals(CredentialOfferStatusType.CANCELLED, CredentialOfferMapper.toCredentialStatusType(UpdateCredentialStatusRequestTypeDto.CANCELLED));
        assertNull(null);
    }

    @Test
    void toCredentialOfferMetadataDtoFromDto_returnsNullIfInputNull() {
        assertNull(CredentialOfferMapper.toCredentialOfferMetadata(null));
    }

    @Test
    void toCredentialOfferMetadataDtoFromDto_mapsFieldsCorrectly() {
        CredentialOfferMetadataDto dto = new CredentialOfferMetadataDto(true, null, null);
        CredentialOfferMetadata metadata = CredentialOfferMapper.toCredentialOfferMetadata(dto);
        assertNotNull(metadata);
        assertEquals(true, metadata.deferred());
    }

    @Test
    void toCredentialOfferMetadata_Dto_returnsDefaultIfInputNull() {
        CredentialOfferMetadataDto result = CredentialOfferMapper.toCredentialOfferMetadataDto(null);
        assertNotNull(result);
        assertNull(result.deferred());
    }

    @Test
    void toCredentialOfferMetadata_Dto_mapsFieldsCorrectly() {
        CredentialOfferMetadata metadata = new CredentialOfferMetadata(false, null, null);
        CredentialOfferMetadataDto dto = CredentialOfferMapper.toCredentialOfferMetadataDto(metadata);
        assertNotNull(dto);
        assertEquals(false, dto.deferred());
    }

    private CredentialOffer getCredentialOffer(CredentialOfferMetadata deferred, CredentialManagement mgmt) {
        CredentialOffer offer = mock(CredentialOffer.class);
        when(offer.getCredentialStatus()).thenReturn(CredentialOfferStatusType.OFFERED);
        when(offer.getMetadataCredentialSupportedId()).thenReturn(List.of("id1"));
        when(offer.getCredentialMetadata()).thenReturn(deferred);
        when(offer.getHolderJWKs()).thenReturn(List.of("jwk1", "jwk2"));
        when(offer.getClientAgentInfo()).thenReturn(new ClientAgentInfo("ip", "ua", "lang", "enc"));
        Instant now = Instant.now();
        when(offer.getOfferExpirationTimestamp()).thenReturn(now.getEpochSecond());
        when(offer.getCredentialValidFrom()).thenReturn(now);
        when(offer.getCredentialValidUntil()).thenReturn(now);
        when(offer.getCredentialRequest()).thenReturn(null);
        when(offer.getCredentialManagement()).thenReturn(mgmt);
        return offer;
    }
}