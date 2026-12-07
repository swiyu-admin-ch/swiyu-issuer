package ch.admin.bj.swiyu.issuer.service.credential;

import ch.admin.bj.swiyu.issuer.common.config.ApplicationProperties;
import ch.admin.bj.swiyu.issuer.common.exception.*;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.*;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.statemachine.CredentialStateMachineConfig;
import ch.admin.bj.swiyu.issuer.domain.openid.credentialrequest.CredentialRequestClass;
import ch.admin.bj.swiyu.issuer.domain.openid.credentialrequest.holderbinding.ProofJwt;
import ch.admin.bj.swiyu.issuer.domain.openid.metadata.CredentialConfiguration;
import ch.admin.bj.swiyu.issuer.domain.openid.metadata.IssuerMetadata;
import ch.admin.bj.swiyu.issuer.domain.openid.metadata.MetadataClaimDescriptor;
import ch.admin.bj.swiyu.issuer.dto.oid4vci.CredentialEnvelopeDto;
import ch.admin.bj.swiyu.issuer.dto.oid4vci.DeferredCredentialEndpointRequestDto;
import ch.admin.bj.swiyu.issuer.dto.oid4vci.OAuthTokenDto;
import ch.admin.bj.swiyu.issuer.dto.oid4vci.issuance.CreateCredentialRequestDto;
import ch.admin.bj.swiyu.issuer.dto.oid4vci.issuance.ProofsDto;
import ch.admin.bj.swiyu.issuer.service.CredentialOfferExpirationService;
import ch.admin.bj.swiyu.issuer.service.CredentialStateService;
import ch.admin.bj.swiyu.issuer.service.MetadataService;
import ch.admin.bj.swiyu.issuer.service.OAuthService;
import ch.admin.bj.swiyu.issuer.service.SdJwtCredential;
import ch.admin.bj.swiyu.issuer.service.enc.JweService;
import ch.admin.bj.swiyu.issuer.service.management.CredentialManagementService;
import ch.admin.bj.swiyu.issuer.service.offer.CredentialFormatFactory;
import ch.admin.bj.swiyu.issuer.service.persistence.CredentialPersistenceService;
import ch.admin.bj.swiyu.issuer.service.renewal.BusinessIssuerRenewalApiClient;
import ch.admin.bj.swiyu.issuer.service.statuslist.StatusListOrchestrator;
import ch.admin.bj.swiyu.issuer.service.statuslist.StatusListPersistenceService;
import ch.admin.bj.swiyu.issuer.service.webhook.DeferredEvent;
import ch.admin.bj.swiyu.issuer.service.webhook.EventProducerService;
import ch.admin.bj.swiyu.statuslist.TokenStatusList;
import org.jetbrains.annotations.NotNull;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.mockito.Mock;
import org.mockito.Mockito;
import org.springframework.context.ApplicationEventPublisher;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.time.Instant;
import java.util.*;

import static ch.admin.bj.swiyu.issuer.common.exception.CredentialRequestError.CREDENTIAL_REQUEST_DENIED;
import static ch.admin.bj.swiyu.issuer.service.CredentialStateMachineTestHelper.mockCredentialStateMachine;
import static ch.admin.bj.swiyu.issuer.service.test.TestServiceUtils.getCredentialManagement;
import static ch.admin.bj.swiyu.issuer.service.test.TestServiceUtils.getCredentialOffer;
import static java.time.Instant.now;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class CredentialServiceOrchestratorTest {
    private final Map<String, Object> offerData = Map.of("hello", "world");
    private final ObjectMapper objectMapper = new ObjectMapper();
    @Mock
    CredentialOfferRepository credentialOfferRepository;
    CredentialManagementRepository credentialManagementRepository;
    CredentialServiceOrchestrator credentialServiceOrchestrator;
    private StatusListOrchestrator statusListOrchestrator;
    private IssuerMetadata issuerMetadata;
    private StatusList statusList;
    private CredentialFormatFactory credentialFormatFactory;
    private ApplicationProperties applicationProperties;
    private HolderBindingService holderBindingService;
    private CredentialConfiguration credentialConfiguration;
    private ApplicationEventPublisher applicationEventPublisher;
    private OAuthService oAuthService;
    private CredentialStateMachine credentialStateMachine;

    @BeforeEach
    void setUp() throws IOException {
        statusListOrchestrator = Mockito.mock(StatusListOrchestrator.class);
        issuerMetadata = Mockito.mock(IssuerMetadata.class);
        credentialFormatFactory = Mockito.mock(CredentialFormatFactory.class);
        applicationProperties = Mockito.mock(ApplicationProperties.class);
        holderBindingService = Mockito.mock(HolderBindingService.class);
        credentialOfferRepository = Mockito.mock(CredentialOfferRepository.class);
        credentialManagementRepository = Mockito.mock(CredentialManagementRepository.class);
        applicationEventPublisher = Mockito.mock(ApplicationEventPublisher.class);
        CredentialManagementService credentialManagementService = Mockito.mock(CredentialManagementService.class);
        BusinessIssuerRenewalApiClient renewalApiClient = Mockito.mock(BusinessIssuerRenewalApiClient.class);
        credentialStateMachine = Mockito.mock(CredentialStateMachine.class);
        MetadataService metadataService = Mockito.mock(MetadataService.class);

        mockCredentialStateMachine(credentialStateMachine);

        var persistenceService = Mockito.mock(CredentialPersistenceService.class);
        var statusListPersistenceService = Mockito.mock(StatusListPersistenceService.class);
        when(persistenceService.saveCredentialOffer(any())).thenAnswer(invocation -> credentialOfferRepository.save(invocation.getArgument(0)));
        var credentialStateService = new CredentialStateService(credentialStateMachine, persistenceService, statusListPersistenceService);
        var credentialOfferExpirationService = new CredentialOfferExpirationService(persistenceService, credentialStateService);

        JweService jweService = Mockito.mock(JweService.class);
        EventProducerService eventProducerService = new EventProducerService(applicationEventPublisher, objectMapper);

        oAuthService = new OAuthService(applicationProperties, eventProducerService, credentialOfferRepository, credentialManagementRepository, credentialStateMachine, credentialOfferExpirationService);

        // validator is static utility now
        var credentialEnvelopeService = new CredentialEnvelopeService(
                credentialFormatFactory,
                jweService,
                holderBindingService,
                eventProducerService,
                issuerMetadata,
                credentialStateMachine,
                credentialOfferRepository,
                credentialManagementRepository,
                applicationProperties);
        var credentialRenewalService = new CredentialRenewalService(
                applicationProperties,
                renewalApiClient,
                credentialManagementService,
                credentialManagementRepository,
                credentialEnvelopeService,
                metadataService);
        var deferredCredentialService = new DeferredCredentialService(
                credentialOfferRepository,
                credentialManagementRepository,
                credentialFormatFactory,
                jweService,
                oAuthService,
                eventProducerService,
                credentialStateMachine,
                credentialOfferExpirationService);
        var credentialIssuanceService = new CredentialIssuanceService(
                oAuthService,
                credentialEnvelopeService,
                credentialRenewalService,
                credentialOfferExpirationService
        );

        credentialServiceOrchestrator = new CredentialServiceOrchestrator(
                credentialIssuanceService,
                deferredCredentialService
        );

        var statusListToken = new TokenStatusList(2, 10000);
        statusList = StatusList.builder()
                .config(Map.of("bits", 2))
                .uri("https://localhost:8080/status")
                .statusZipped(statusListToken.getStatusListClaims().get("lst").toString())
                .maxLength(10000)
                .build();

        credentialConfiguration = mock(CredentialConfiguration.class);
        when(credentialConfiguration.getFormat()).thenReturn("dc+sd-jwt");
        when(credentialConfiguration.getVct()).thenReturn("test-vct");

        when(issuerMetadata.getCredentialConfigurationById("test")).thenReturn(credentialConfiguration);
        when(issuerMetadata.getCredentialConfigurationSupported()).thenReturn(Map.of("test", credentialConfiguration));
        when(jweService.issuerMetadataWithEncryptionOptions()).thenReturn(issuerMetadata);
        when(metadataService.getUnsignedIssuerMetadata()).thenReturn(issuerMetadata);

    }

    @Test
    void givenExpiredOffer_whenCredentialIsCreated_throws() {
        // GIVEN
        var uuid = UUID.randomUUID();
        var preAuthorizedCode = UUID.randomUUID();

        var expirationTimeStamp = Instant.now().minusSeconds(10).getEpochSecond();
        var offer = getCredentialOffer(CredentialOfferStatusType.OFFERED, expirationTimeStamp, offerData, preAuthorizedCode, null, null);
        var mgmt = CredentialManagement.builder()
                .accessToken(uuid)
                .credentialManagementStatus(CredentialStatusManagementType.ISSUED)
                .accessTokenExpirationTimestamp(Instant.now().plusSeconds(600).getEpochSecond())
                .credentialOffers(Set.of(offer))
                .build();
        offer.setCredentialManagement(mgmt);

        when(credentialManagementRepository.findByAccessToken(uuid)).thenReturn(Optional.of(mgmt));
        when(credentialOfferRepository.save(any())).thenAnswer(invocation -> invocation.getArgument(0));

        // WHEN credential is created for offer with expired timestamp
        var credentialRequestDto = getCredentialRequestDto("test", null);
        var uuidString = uuid.toString();
        assertThrows(RenewalException.class, () ->
                credentialServiceOrchestrator.createCredential(credentialRequestDto, uuidString, null, null));

        // THEN Status is changed and offer data is cleared
        assertEquals(CredentialOfferStatusType.EXPIRED, offer.getCredentialStatus());
        assertNull(offer.getOfferData());
    }

    @Test
    void givenExpiredOffer_whenTokenIsCreated_throwsOAuthException() {
        var uuid = UUID.randomUUID();
        var expirationTimeStamp = Instant.now().minusSeconds(10).getEpochSecond();
        var mgmt = getCredentialManagement(CredentialStatusManagementType.INIT, UUID.randomUUID());
        var offer = getCredentialOffer(CredentialOfferStatusType.OFFERED, expirationTimeStamp, offerData, uuid, null, null);
        offer.setCredentialManagement(mgmt);

        when(credentialOfferRepository.findByPreAuthorizedCode(uuid)).thenReturn(Optional.of(offer));

        // WHEN credential is created for offer with expired timestamp
        var uuidString = uuid.toString();
        var ex = assertThrows(CredentialOfferNotProcessableOAuthException.class,
                () -> oAuthService.getCredentialOfferWithTokenRequestData(uuidString, null));

        // THEN Status is changed and offer data is cleared
        assertEquals(CredentialOfferStatusType.EXPIRED, offer.getCredentialStatus());
        assertNull(offer.getOfferData());
        assertEquals("INVALID_GRANT", ex.getError().toString());
        assertEquals("Credential Offer has already been used", ex.getMessage());
    }


    @Test
    void testCreateCredential_deferred() throws JacksonException {

        var credentialRequestDto = getCredentialRequestDto("test", null);
        var clientInfo = getClientInfo();

        CredentialOffer credentialOffer = getCredentialOffer(
                CredentialOfferStatusType.IN_PROGRESS,
                Instant.now().plusSeconds(600).getEpochSecond(),
                offerData,
                UUID.randomUUID(),
                new CredentialOfferMetadata(true, null, null),
                null);
        var mgmt = CredentialManagement.builder()
                .accessToken(UUID.randomUUID())
                .accessTokenExpirationTimestamp(Instant.now().plusSeconds(600).getEpochSecond())
                .credentialOffers(Set.of(credentialOffer))
                .build();

        credentialOffer.setCredentialManagement(mgmt);

        when(credentialManagementRepository.findByAccessToken(mgmt.getAccessToken())).thenReturn(Optional.of(mgmt));
        when(credentialOfferRepository.findByPreAuthorizedCode(any(UUID.class))).thenReturn(Optional.empty());

        // Mock the factory to return the builder
        var sdJwtCredential = mock(SdJwtCredential.class);
        when(credentialFormatFactory.getFormatBuilder(anyString())).thenReturn(sdJwtCredential);
        when(sdJwtCredential.credentialOffer(any())).thenReturn(sdJwtCredential);
        when(sdJwtCredential.credentialResponseEncryption(any(), any())).thenReturn(sdJwtCredential);
        when(sdJwtCredential.holderBindings(anyList())).thenReturn(sdJwtCredential);
        when(sdJwtCredential.credentialType(anyList())).thenReturn(sdJwtCredential);
        when(statusListOrchestrator.lockAndValidateStatusListsForOffer(any())).thenReturn(List.of(statusList));

        var claim = new MetadataClaimDescriptor();
        claim.setMandatory(true);
        // claim.setValueType("string");
        var credConfig = mock(CredentialConfiguration.class);
        // when(credConfig.getCredentialDefinition()).thenReturn(null);
        // when(credConfig.getCredentialMetadata().getClaimDescriptor()).thenReturn(Map.of("hello", claim));
        when(credConfig.getFormat()).thenReturn("dc+sd-jwt");
        when(credConfig.getVct()).thenReturn("test-vct");

        when(credConfig.getCryptographicBindingMethodsSupported()).thenReturn(List.of("jwk"));
        when(issuerMetadata.getCredentialConfigurationSupported()).thenReturn(Map.of("test", credConfig));
        when(issuerMetadata.getCredentialConfigurationById(any())).thenReturn(credConfig);

        credentialServiceOrchestrator.createCredential(credentialRequestDto, mgmt.getAccessToken().toString(), clientInfo, null);

        // check if is issued && data removed
        assertEquals(CredentialOfferStatusType.DEFERRED, credentialOffer.getCredentialStatus());
        String clientInfoString = objectMapper.writeValueAsString(clientInfo);
        var stateChangeEvent = new DeferredEvent(credentialOffer.getId(), clientInfoString);
        verify(applicationEventPublisher).publishEvent(stateChangeEvent);
    }

    // only for V2!
    @Test
    void testCreateCredentialFromDeferredRequest_notReady_noException() {

        UUID accessToken = UUID.randomUUID();

        CredentialOffer credentialOffer = getCredentialOffer(
                CredentialOfferStatusType.DEFERRED,
                Instant.now().plusSeconds(600).getEpochSecond(),
                Map.of(),
                UUID.randomUUID(),
                new CredentialOfferMetadata(true, null, null),
                UUID.randomUUID());
        var mgmt = CredentialManagement.builder()
                .accessToken(accessToken)
                .accessTokenExpirationTimestamp(Instant.now().plusSeconds(600).getEpochSecond())
                .credentialOffers(Set.of(credentialOffer))
                .build();

        credentialOffer.setCredentialManagement(mgmt);

        // Mock the factory to return the builder
        var sdJwtCredential = mock(SdJwtCredential.class);
        when(credentialFormatFactory.getFormatBuilder(anyString())).thenReturn(sdJwtCredential);
        when(sdJwtCredential.credentialOffer(any())).thenReturn(sdJwtCredential);
        when(sdJwtCredential.credentialResponseEncryption(any(), any())).thenReturn(sdJwtCredential);
        when(sdJwtCredential.holderBindings(any())).thenReturn(sdJwtCredential);
        when(sdJwtCredential.credentialType(any())).thenReturn(sdJwtCredential);

        DeferredCredentialEndpointRequestDto deferredRequest = new DeferredCredentialEndpointRequestDto(credentialOffer.getTransactionId(), null);

        when(credentialManagementRepository.findByAccessToken(accessToken)).thenReturn(Optional.of(mgmt));
        when(credentialOfferRepository.findByPreAuthorizedCode(any(UUID.class))).thenReturn(Optional.empty());

        // Act
        var accessTokenString = accessToken.toString();

        credentialServiceOrchestrator.createCredentialFromDeferredRequest(deferredRequest, accessTokenString);
    }

    @ParameterizedTest
    @EnumSource(value = CredentialOfferStatusType.class, names = {"CANCELLED", "EXPIRED", "ISSUED"})
    void testCreateCredentialFromDeferredRequest_withInvalidStatus_thenException(CredentialOfferStatusType status) {

        UUID accessToken = UUID.randomUUID();

        CredentialOffer credentialOffer = getCredentialOffer(
                status,
                Instant.now().plusSeconds(600).getEpochSecond(),
                Map.of(),
                UUID.randomUUID(),
                new CredentialOfferMetadata(true, null, null),
                UUID.randomUUID());
        var mgmt = CredentialManagement.builder()
                .accessToken(accessToken)
                .accessTokenExpirationTimestamp(Instant.now().plusSeconds(600).getEpochSecond())
                .credentialOffers(Set.of(credentialOffer))
                .build();

        DeferredCredentialEndpointRequestDto deferredRequest = new DeferredCredentialEndpointRequestDto(credentialOffer.getTransactionId(), null);

        when(credentialManagementRepository.findByAccessToken(accessToken)).thenReturn(Optional.of(mgmt));
        when(credentialOfferRepository.findByPreAuthorizedCode(any(UUID.class))).thenReturn(Optional.empty());

        // Act
        var accessTokenString = accessToken.toString();
        var exception = assertThrows(Oid4vcException.class, () ->
                credentialServiceOrchestrator.createCredentialFromDeferredRequest(deferredRequest, accessTokenString));

        assertEquals(CREDENTIAL_REQUEST_DENIED, exception.getError());
        assertEquals("The credential cannot be issued anymore, the offer was either cancelled or expired", exception.getMessage());
    }

    @Test
    void testCreateCredentialFromDeferredRequest_accesTokenExpired_thenException() {

        UUID transactionId = UUID.randomUUID();
        UUID accessToken = UUID.randomUUID();

        DeferredCredentialEndpointRequestDto deferredRequest = new DeferredCredentialEndpointRequestDto(transactionId, null);

        CredentialOffer credentialOffer = getCredentialOffer(
                CredentialOfferStatusType.DEFERRED,
                Instant.now().minusSeconds(600).getEpochSecond(),
                Map.of(),
                UUID.randomUUID(),
                new CredentialOfferMetadata(true, null, null),
                transactionId);
        var mgmt = CredentialManagement.builder()
                .accessToken(accessToken)
                .accessTokenExpirationTimestamp(Instant.now().minusSeconds(600).getEpochSecond())
                .credentialOffers(Set.of(credentialOffer))
                .build();

        when(credentialManagementRepository.findByAccessToken(accessToken)).thenReturn(Optional.of(mgmt));

        // Act
        var accessTokenString = accessToken.toString();
        var exception = assertThrows(OAuthException.class, () ->
                credentialServiceOrchestrator.createCredentialFromDeferredRequest(deferredRequest, accessTokenString));

        assertEquals("Invalid accessToken", exception.getMessage());
    }

    @Test
    void testCreateCredentialFromDeferredRequest_success() {

        UUID transactionId = UUID.randomUUID();
        UUID accessToken = UUID.randomUUID();

        DeferredCredentialEndpointRequestDto deferredRequest = new DeferredCredentialEndpointRequestDto(transactionId, null);

        CredentialOffer credentialOffer = spy(getCredentialOffer(
                CredentialOfferStatusType.READY,
                Instant.now().plusSeconds(600).getEpochSecond(),
                offerData,
                UUID.randomUUID(),
                new CredentialOfferMetadata(true, null, null),
                transactionId));
        var mgmt = CredentialManagement.builder()
                .accessToken(accessToken)
                .accessTokenExpirationTimestamp(Instant.now().plusSeconds(600).getEpochSecond())
                .credentialOffers(Set.of(credentialOffer))
                .build();

        credentialOffer.setCredentialManagement(mgmt);

        when(credentialManagementRepository.findByAccessToken(accessToken)).thenReturn(Optional.of(mgmt));
        when(credentialOfferRepository.findByPreAuthorizedCode(any(UUID.class))).thenReturn(Optional.empty());

        // Mock the factory to return the builder
        var sdJwtCredential = mock(SdJwtCredential.class);
        when(credentialFormatFactory.getFormatBuilder(anyString())).thenReturn(sdJwtCredential);
        when(sdJwtCredential.credentialOffer(any())).thenReturn(sdJwtCredential);
        when(sdJwtCredential.credentialResponseEncryption(any(), any())).thenReturn(sdJwtCredential);
        when(sdJwtCredential.holderBindings(any())).thenReturn(sdJwtCredential);
        when(sdJwtCredential.credentialType(any())).thenReturn(sdJwtCredential);

        // Act
        credentialServiceOrchestrator.createCredentialFromDeferredRequest(deferredRequest, accessToken.toString());

        // check if is issued && data removed
        assertEquals(CredentialOfferStatusType.ISSUED, credentialOffer.getCredentialStatus());
        assertNull(credentialOffer.getOfferData());
        assertNull(credentialOffer.getTransactionId());
        assertNull(credentialOffer.getHolderJWKs());
        assertNull(credentialOffer.getClientAgentInfo());

        verify(credentialOfferRepository).save(credentialOffer);
        verify(credentialStateMachine).sendEventAndUpdateStatus(credentialOffer, CredentialStateMachineConfig.CredentialOfferEvent.ISSUE);
    }

    @Test
    void issueOAuthToken_thenSuccess() {
        UUID preAuthCode = UUID.randomUUID();
        UUID accessToken = UUID.randomUUID();

        CredentialOffer credentialOffer = getCredentialOffer(
                CredentialOfferStatusType.OFFERED,
                Instant.now().plusSeconds(600).getEpochSecond(),
                offerData,
                UUID.randomUUID(),
                null, null);

        var mgmt = CredentialManagement.builder()
                .accessToken(accessToken)
                .accessTokenExpirationTimestamp(Instant.now().plusSeconds(600).getEpochSecond())
                .credentialOffers(Set.of(credentialOffer))
                .credentialManagementStatus(CredentialStatusManagementType.INIT)
                .build();

        credentialOffer.setCredentialManagement(mgmt);
        when(credentialOfferRepository.findByPreAuthorizedCode(preAuthCode)).thenReturn(Optional.of(credentialOffer));
        when(applicationProperties.getTokenTTL()).thenReturn(600L);

        var loadedOffer = oAuthService.getCredentialOfferWithTokenRequestData(preAuthCode.toString(), null);
        OAuthTokenDto token = oAuthService.issueOAuthToken(loadedOffer);

        assertEquals(mgmt.getAccessToken().toString(), token.getAccessToken());
        assertEquals(600, token.getExpiresIn());
        verify(credentialManagementRepository).save(mgmt);
        verify(credentialStateMachine).sendEventAndUpdateStatus(credentialOffer, CredentialStateMachineConfig.CredentialOfferEvent.CLAIM);
    }

    @Test
    void issueOAuthToken_invalidStatus_throwsException() {
        UUID preAuthCode = UUID.randomUUID();

        CredentialOffer credentialOffer = getCredentialOffer(
                CredentialOfferStatusType.READY,
                Instant.now().plusSeconds(600).getEpochSecond(),
                offerData,
                UUID.randomUUID(),
                null, null);
        when(credentialOfferRepository.findByPreAuthorizedCode(preAuthCode)).thenReturn(Optional.of(credentialOffer));
        when(applicationProperties.getTokenTTL()).thenReturn(600L);

        var preAuthCodeString = preAuthCode.toString();
        var exception = assertThrows(CredentialOfferNotProcessableOAuthException.class, () -> oAuthService.getCredentialOfferWithTokenRequestData(preAuthCodeString, null));

        assertEquals("Credential Offer has already been used", exception.getMessage());
    }

    @Test
    void createCredential_deferred_thenSuccess() throws JacksonException {
        // Arrange
        CreateCredentialRequestDto requestDto = mock(CreateCredentialRequestDto.class);
        UUID accessToken = UUID.randomUUID();

        CredentialRequestClass credentialRequest = mock(CredentialRequestClass.class);
        ClientAgentInfo clientInfo = mock(ClientAgentInfo.class);

        var mgmt = CredentialManagement.builder()
                .accessToken(accessToken)
                .accessTokenExpirationTimestamp(Instant.now().plusSeconds(600).getEpochSecond())
                .build();

        CredentialOffer offer = mockCredentialOffer(true, mgmt);

        mgmt.setCredentialOffers(Set.of(offer));


        when(credentialManagementRepository.findByAccessToken(accessToken)).thenReturn(Optional.of(mgmt));
        when(credentialOfferRepository.findByIdForUpdate(any(UUID.class))).thenReturn(Optional.of(offer));
        when(credentialOfferRepository.findByPreAuthorizedCode(any(UUID.class))).thenReturn(Optional.empty());
        when(applicationProperties.getMinDeferredOfferIntervalSeconds()).thenReturn(600L);

        List<ProofJwt> proofs = List.of(mock(ProofJwt.class));
        when(credentialRequest.getProofs(anyInt(), anyInt(), any())).thenReturn(proofs);
        when(holderBindingService.getValidateHolderPublicKeys(credentialRequest, offer)).thenReturn(proofs);

        mockVCBuilder(offer);
        when(issuerMetadata.getCredentialConfigurationById(anyString())).thenReturn(credentialConfiguration);

        credentialServiceOrchestrator.createCredential(requestDto, accessToken.toString(), clientInfo, null);

        verify(offer).initializeDeferredState(any(), any(), anyList(), anyList(), any(), any());
        verify(credentialOfferRepository).save(offer);
        var stateChangeEvent = new DeferredEvent(offer.getId(), objectMapper.writeValueAsString(clientInfo));
        verify(applicationEventPublisher).publishEvent(stateChangeEvent);
    }

    @Test
    void createCredential_nonDeferred_thenSuccess() {
        // Arrange
        CreateCredentialRequestDto requestDto = mock(CreateCredentialRequestDto.class);
        UUID accessToken = UUID.randomUUID();
        var proofs = List.of(mock(ProofJwt.class));

        CredentialRequestClass credentialRequest = CredentialRequestClass.builder()
                .credentialConfigurationId("test")
                .proof(Map.of("proofs", proofs))
                .build();
        ClientAgentInfo clientInfo = mock(ClientAgentInfo.class);

        var mgmt = CredentialManagement.builder()
                .accessToken(accessToken)
                .accessTokenExpirationTimestamp(Instant.now().plusSeconds(600).getEpochSecond())
                .credentialManagementStatus(CredentialStatusManagementType.INIT)
                .build();

        CredentialOffer offer = mockCredentialOffer(false, mgmt);

        mgmt.setCredentialOffers(Set.of(offer));

        offer.setCredentialManagement(mgmt);
        when(credentialManagementRepository.findByAccessToken(accessToken)).thenReturn(Optional.of(mgmt));
        when(credentialOfferRepository.findByIdForUpdate(any(UUID.class))).thenReturn(Optional.of(offer));
        when(credentialOfferRepository.findByPreAuthorizedCode(any(UUID.class))).thenReturn(Optional.empty());

        when(holderBindingService.getValidateHolderPublicKeys(credentialRequest, offer)).thenReturn(proofs);

        mockVCBuilder(offer);
        when(issuerMetadata.getCredentialConfigurationById(anyString())).thenReturn(credentialConfiguration);

        credentialServiceOrchestrator.createCredential(requestDto, accessToken.toString(), clientInfo, null);

        verify(credentialOfferRepository, atLeastOnce()).save(offer);
        verify(credentialStateMachine).sendEventAndUpdateStatus(offer, CredentialStateMachineConfig.CredentialOfferEvent.ISSUE);
    }

    @Test
    void issueOAuthToken_withInvalidUUIDPreAuthCode_throwsOAuthException() {
        var invalidPreAuthCode = "definitely-not-a-uuid";

        var exception = assertThrows(OAuthException.class, () ->
                oAuthService.getCredentialOfferWithTokenRequestData(invalidPreAuthCode, null));

        assertEquals("INVALID_REQUEST", exception.getError().toString());
        assertEquals("Expecting a correct UUID", exception.getMessage());
    }

    @Test
    void createCredentialFromDeferredRequest_withInvalidTransactionId_throwsOAuthException() {
        UUID accessToken = UUID.randomUUID();
        UUID transactionId = UUID.randomUUID();
        var expirationTimeStamp = now().plusSeconds(1000).getEpochSecond();
        DeferredCredentialEndpointRequestDto deferredRequest = new DeferredCredentialEndpointRequestDto(transactionId, null);
        var offer = getCredentialOffer(CredentialOfferStatusType.IN_PROGRESS, expirationTimeStamp, offerData, UUID.randomUUID(), null, UUID.randomUUID());
        var mgmt = CredentialManagement.builder()
                .accessToken(accessToken)
                .accessTokenExpirationTimestamp(Instant.now().plusSeconds(600).getEpochSecond())
                .credentialOffers(Set.of(offer))
                .build();

        when(credentialManagementRepository.findByAccessToken(accessToken)).thenReturn(Optional.of(mgmt));
        var accessTokenString = accessToken.toString();
        var exception = assertThrows(Oid4vcException.class, () -> credentialServiceOrchestrator.createCredentialFromDeferredRequest(deferredRequest, accessTokenString));

        assertEquals(CredentialRequestError.INVALID_TRANSACTION_ID, exception.getError());
        assertEquals("Invalid transaction id", exception.getMessage());
    }

    @Test
    void createCredentialFromDeferredRequest_withExpiredOffer_throwsCredentialOfferNotProcessableException() {
        UUID accessToken = UUID.randomUUID();
        UUID transactionId = UUID.randomUUID();
        var offerExpirationTimestamp = now().minusSeconds(1).getEpochSecond();
        DeferredCredentialEndpointRequestDto deferredRequest = new DeferredCredentialEndpointRequestDto(transactionId, null);
        var mgmt = CredentialManagement.builder()
                .accessToken(accessToken)
                .accessTokenExpirationTimestamp(now().plusSeconds(600).getEpochSecond())
                .build();
        var offer = getCredentialOffer(CredentialOfferStatusType.DEFERRED, offerExpirationTimestamp, offerData,
                UUID.randomUUID(), new CredentialOfferMetadata(true, null, null), transactionId);
        offer.setCredentialManagement(mgmt);
        mgmt.setCredentialOffers(Set.of(offer));

        when(credentialManagementRepository.findByAccessToken(accessToken)).thenReturn(Optional.of(mgmt));
        when(credentialOfferRepository.save(any())).thenAnswer(invocation -> invocation.getArgument(0));

        var exception = assertThrows(CredentialOfferNotProcessableException.class, () ->
                credentialServiceOrchestrator.createCredentialFromDeferredRequest(deferredRequest, accessToken.toString()));

        assertEquals(CREDENTIAL_REQUEST_DENIED, exception.getError());
        assertEquals("The credential cannot be issued anymore, the offer was either cancelled or expired", exception.getMessage());
        assertEquals(CredentialOfferStatusType.EXPIRED, offer.getCredentialStatus());
        verify(credentialStateMachine).sendEventAndUpdateStatus(offer, CredentialStateMachineConfig.CredentialOfferEvent.EXPIRE);
        verify(credentialOfferRepository).save(offer);
    }

    @ParameterizedTest
    @EnumSource(value = CredentialOfferStatusType.class, names = {"CANCELLED", "EXPIRED", "READY", "DEFERRED"})
    void createCredentialEnvelopeDto_withInvalidSatus_throwsOAuthException(CredentialOfferStatusType status) {
        UUID accessToken = UUID.randomUUID();
        UUID transactionId = UUID.randomUUID();
        var expirationTimeStamp = now().plusSeconds(100).getEpochSecond();
        var credentialRequestDto = getCredentialRequestDto("test", null);
        var offer = getCredentialOffer(status, expirationTimeStamp, offerData, UUID.randomUUID(), null, transactionId);
        var mgmt = CredentialManagement.builder()
                .accessToken(accessToken)
                .credentialManagementStatus(CredentialStatusManagementType.ISSUED)
                .accessTokenExpirationTimestamp(expirationTimeStamp)
                .credentialOffers(Set.of(offer))
                .build();
        offer.setCredentialManagement(mgmt);

        when(credentialManagementRepository.findByAccessToken(accessToken)).thenReturn(Optional.of(mgmt));
        var accessTokenString = accessToken.toString();
        assertThrows(RenewalException.class, () -> credentialServiceOrchestrator.createCredential(credentialRequestDto, accessTokenString, null, null));
    }

    @Test
    void createCredentialEnvelopeDto_withUnsupportedCredentialType_throwsOAuthException() {
        UUID accessToken = UUID.randomUUID();
        UUID transactionId = UUID.randomUUID();
        var expirationTimeStamp = now().plusSeconds(100).getEpochSecond();
        CreateCredentialRequestDto credentialRequestDto = getCredentialRequestDto("not-test", null);
        var offer = getCredentialOffer(CredentialOfferStatusType.IN_PROGRESS, expirationTimeStamp, offerData, UUID.randomUUID(), null, transactionId);
        var config = mock(CredentialConfiguration.class);
        var mgmt = CredentialManagement.builder()
                .accessToken(accessToken)
                .accessTokenExpirationTimestamp(Instant.now().plusSeconds(600).getEpochSecond())
                .credentialOffers(Set.of(offer))
                .build();
        offer.setCredentialManagement(mgmt);
        when(config.getFormat()).thenReturn("dc+sd-jwt");

        when(credentialManagementRepository.findByAccessToken(accessToken)).thenReturn(Optional.of(mgmt));
        when(issuerMetadata.getCredentialConfigurationById(any())).thenReturn(config);
        var accessTokenString = accessToken.toString();
        var exception = assertThrows(Oid4vcException.class, () -> credentialServiceOrchestrator.createCredential(credentialRequestDto, accessTokenString, null, null));

        assertEquals(CredentialRequestError.UNKNOWN_CREDENTIAL_CONFIGURATION, exception.getError());
        assertEquals("Mismatch between requested and offered credential configuration id.", exception.getMessage());
    }

    private CredentialOffer mockCredentialOffer(boolean isDeferred, CredentialManagement mgmt) {
        CredentialOffer credentialOffer = mock(CredentialOffer.class);

        when(credentialOffer.getCredentialStatus()).thenReturn(CredentialOfferStatusType.IN_PROGRESS);
        when(credentialOffer.getMetadataCredentialSupportedId()).thenReturn(List.of("test"));

        if (isDeferred) {
            when(credentialOffer.isDeferredOffer()).thenReturn(true);
        } else {
            when(credentialOffer.isDeferredOffer()).thenReturn(false);
        }
        when(credentialOffer.getTransactionId()).thenReturn(UUID.randomUUID());
        when(credentialOffer.getCredentialManagement()).thenReturn(mgmt);

        return credentialOffer;
    }

    private void mockVCBuilder(CredentialOffer credentialOffer) {
        SdJwtCredential vcBuilder = mock(SdJwtCredential.class);
        when(credentialFormatFactory.getFormatBuilder("test")).thenReturn(vcBuilder);
        when(vcBuilder.credentialOffer(credentialOffer)).thenReturn(vcBuilder);
        when(vcBuilder.credentialResponseEncryption(any(), any())).thenReturn(vcBuilder);
        when(vcBuilder.holderBindings(anyList())).thenReturn(vcBuilder);
        when(vcBuilder.credentialType(anyList())).thenReturn(vcBuilder);

        CredentialEnvelopeDto deferredEnvelope = mock(CredentialEnvelopeDto.class);
        when(vcBuilder.buildDeferredCredential(any(UUID.class))).thenReturn(deferredEnvelope);

        CredentialEnvelopeDto issuedEnvelope = mock(CredentialEnvelopeDto.class);
        when(vcBuilder.buildCredentialEnvelope()).thenReturn(issuedEnvelope);
    }

    private @NotNull CreateCredentialRequestDto getCredentialRequestDto(String credentialConfigurationId, ProofsDto proofs) {
        return new CreateCredentialRequestDto(
                credentialConfigurationId,
                proofs,
                null
        );
    }

    private @NotNull ClientAgentInfo getClientInfo() {
        return new ClientAgentInfo("test-agent", "1.0", "test-client", "test-client-id");
    }
}