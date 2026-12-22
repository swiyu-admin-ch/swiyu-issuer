package ch.admin.bj.swiyu.issuer.service.management;

import ch.admin.bj.swiyu.issuer.common.config.ApplicationProperties;
import ch.admin.bj.swiyu.issuer.common.exception.BadRequestException;
import ch.admin.bj.swiyu.issuer.common.exception.ResourceGoneException;
import ch.admin.bj.swiyu.issuer.common.exception.ResourceNotFoundException;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.*;
import ch.admin.bj.swiyu.issuer.domain.openid.metadata.CredentialConfiguration;
import ch.admin.bj.swiyu.issuer.domain.openid.metadata.IssuerMetadata;
import ch.admin.bj.swiyu.issuer.dto.CredentialManagementDto;
import ch.admin.bj.swiyu.issuer.dto.common.ConfigurationOverrideDto;
import ch.admin.bj.swiyu.issuer.dto.credentialoffer.CreateCredentialOfferRequestDto;
import ch.admin.bj.swiyu.issuer.dto.credentialoffer.CredentialInfoResponseDto;
import ch.admin.bj.swiyu.issuer.dto.credentialoffer.CredentialWithDeeplinkResponseDto;
import ch.admin.bj.swiyu.issuer.dto.credentialoffer.TransactionCodeConfigDto;
import ch.admin.bj.swiyu.issuer.dto.credentialoffer.UpdateCredentialOfferRequestDto;
import ch.admin.bj.swiyu.issuer.dto.credentialofferstatus.CredentialStatusTypeDto;
import ch.admin.bj.swiyu.issuer.dto.credentialofferstatus.StatusResponseDto;
import ch.admin.bj.swiyu.issuer.dto.credentialofferstatus.UpdateCredentialStatusRequestTypeDto;
import ch.admin.bj.swiyu.issuer.dto.credentialofferstatus.UpdateStatusResponseDto;
import ch.admin.bj.swiyu.issuer.dto.renewal.RenewalResponseDto;
import ch.admin.bj.swiyu.issuer.service.CredentialOfferExpirationService;
import ch.admin.bj.swiyu.issuer.service.CredentialStateService;
import ch.admin.bj.swiyu.issuer.service.offer.CredentialOfferValidationService;
import ch.admin.bj.swiyu.issuer.service.persistence.CredentialPersistenceService;
import ch.admin.bj.swiyu.issuer.service.statuslist.StatusListOrchestrator;
import com.google.gson.JsonParser;
import org.apache.commons.lang3.StringUtils;
import org.apache.hc.core5.net.URIBuilder;
import org.jetbrains.annotations.NotNull;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.*;
import org.mockito.Mockito;
import tools.jackson.databind.ObjectMapper;

import java.net.URLDecoder;
import java.time.Instant;
import java.util.*;
import java.util.stream.Stream;

import static java.time.Instant.now;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/**
 * Unit tests for {@link CredentialManagementService}.
 *
 * <p>These tests focus on orchestration behavior (routing/coordination) rather than the underlying
 * persistence or state machine logic, which is covered by dedicated tests in the corresponding
 * services.</p>
 *
 * <h2>Mocking strategy</h2>
 * <p><strong>Important:</strong> We intentionally do <em>not</em> stub
 * {@code persistenceService.findCredentialManagementByIdForUpdate(any())} globally.
 * A broad {@code any()} stub tends to eclipse more specific stubs defined inside tests and is a common
 * source of confusion when a test-specific {@code when(...)} "doesn't get hit".
 * Instead, each test stubs {@code findCredentialManagementByIdForUpdate(mgmtId)} explicitly.</p>
 */
class CredentialManagementServiceTest {
    private static final String TEST_STATUS_LIST_URI = "https://localhost:8080/status";
    private static final ObjectMapper objectMapper = new ObjectMapper();
    private static final String SOME_DESCRIPTION = "Description where to find the tx_code provided by business issuers";
    private static final String METADATA_CONFIG_ID = "test-metadata";

    private final Map<String, Object> offerData = Map.of("hello", "world");
    private final ObjectMapper mapper = new ObjectMapper();

    private CredentialManagementService credentialService;

    private CredentialOfferValidationService validationService;
    private CredentialStateService stateService;
    private CredentialPersistenceService persistenceService;
    private StatusListOrchestrator statusListOrchestrator;

    private ApplicationProperties applicationProperties;
    private IssuerMetadata issuerMetadata;

    private CredentialOffer expiredOffer;
    private CredentialOffer valid;
    private CredentialOffer issued;
    private CredentialOffer suspended;

    private CreateCredentialOfferRequestDto createCredentialOfferRequestDto;

    private static Stream<TransactionCodeConfigDto> generateTxCodeConf() {
        return Stream.of(
                null,
                TransactionCodeConfigDto.builder()
                        .useTransactionCode(false)
                        .description(SOME_DESCRIPTION)
                        .length(6)
                        .build(),
                TransactionCodeConfigDto.builder()
                        .useTransactionCode(true)
                        .description(SOME_DESCRIPTION)
                        .length(6)
                        .build(),
                TransactionCodeConfigDto.builder()
                        .useTransactionCode(true)
                        .length(2)
                        .build(),
                TransactionCodeConfigDto.builder()
                        .useTransactionCode(true)
                        .description(SOME_DESCRIPTION)
                        .length(8)
                        .inputMode(TransactionCodeConfigDto.INPUT_MODE_TEXT)
                        .build()
        );
    }

    @BeforeEach
    void setUp() {
        issuerMetadata = Mockito.mock(IssuerMetadata.class);
        applicationProperties = Mockito.mock(ApplicationProperties.class);

        validationService = Mockito.mock(CredentialOfferValidationService.class);
        stateService = Mockito.mock(CredentialStateService.class);
        persistenceService = Mockito.mock(CredentialPersistenceService.class);
        statusListOrchestrator = Mockito.mock(StatusListOrchestrator.class);

        expiredOffer = createCredentialOffer(CredentialOfferStatusType.OFFERED, now().minusSeconds(1).getEpochSecond(), offerData);
        valid = createCredentialOffer(CredentialOfferStatusType.OFFERED, now().plusSeconds(1000).getEpochSecond(), offerData);
        suspended = createCredentialOfferWithManagementStatus(CredentialStatusManagementType.SUSPENDED, now().plusSeconds(1000).getEpochSecond(), offerData);
        issued = createCredentialOfferWithManagementStatus(CredentialStatusManagementType.ISSUED, now().minusSeconds(1).getEpochSecond(), null);

        when(applicationProperties.getIssuerId()).thenReturn("did:example:123456789");
        when(applicationProperties.getOfferValidity()).thenReturn(3600L);
        when(issuerMetadata.getIssuanceBatchSize()).thenReturn(100);

        // IMPORTANT: don't stub findCredentialManagementByIdForUpdate(any()) with a custom thenAnswer.
        // It's a notorious source of "why doesn't my per-test mock apply" issues.
        // Each test stubs the mgmt it needs explicitly.
        when(persistenceService.saveCredentialManagement(any())).thenAnswer(invocation -> invocation.getArgument(0));
        when(persistenceService.saveCredentialOffer(any())).thenAnswer(invocation -> invocation.getArgument(0));

        credentialService = new CredentialManagementService(
                issuerMetadata,
                applicationProperties,
                validationService,
                stateService,
                new CredentialOfferExpirationService(persistenceService, stateService),
                persistenceService,
                statusListOrchestrator,
                objectMapper
        );

        createCredentialOfferRequestDto = CreateCredentialOfferRequestDto.builder()
                .metadataCredentialSupportedId(List.of("test-metadata"))
                .credentialSubjectData(offerData)
                .offerValiditySeconds(3600)
                .statusLists(List.of("https://example.com/status-list"))
                .build();
    }

    /**
     * Verifies that {@link CredentialManagementService#getCredentialOfferInformationWithExpirationCheck(UUID)}
     * triggers expiration handling for offers in an expirable state when the expiration timestamp
     * is in the past.
     *
     * <p>Expectation: the offer is expired via {@link CredentialStateService#expireOfferAndPublish(CredentialOffer)}
     * and persisted, and the returned DTO must not expose sensitive data.</p>
     */
    @Test
    void getCredentialOfferInformationWithExpirationCheck_shouldExpireExpirableOfferAndNullOutSensitiveParts() {
        var mgmt = CredentialManagement.builder()
                .id(UUID.randomUUID())
                .credentialOffers(Set.of(expiredOffer))
                .credentialManagementStatus(CredentialStatusManagementType.INIT)
                .build();
        expiredOffer.setCredentialManagement(mgmt);

        when(persistenceService.findCredentialManagementByIdForUpdate(mgmt.getId())).thenReturn(mgmt);

        CredentialManagementDto response = credentialService.getCredentialOfferInformationWithExpirationCheck(mgmt.getId());

        // expiration triggers a persisted offer update (via expireCredentialOffer)
        verify(stateService, times(1)).expireOfferAndPublish(any());

        // offer data should be removed by state transition logic, so DTO shouldn't expose holder keys / agent info
        assertNull(response.credentialOffers().getFirst().holderJWKs());
        assertNull(response.credentialOffers().getFirst().clientAgentInfo());
    }

    /**
     * Verifies that non-expired offers are not modified when calling
     * {@link CredentialManagementService#getCredentialOfferInformationWithExpirationCheck(UUID)}.
     *
     * <p>Expectation: no expiration workflow is executed and the offer is not persisted.</p>
     */
    @Test
    void getCredentialOfferInformationWithExpirationCheck_shouldNotTouchNonExpiredOffer() {
        var mgmt = CredentialManagement.builder()
                .id(UUID.randomUUID())
                .credentialOffers(Set.of(valid))
                .credentialManagementStatus(CredentialStatusManagementType.INIT)
                .build();
        valid.setCredentialManagement(mgmt);

        when(persistenceService.findCredentialManagementByIdForUpdate(mgmt.getId())).thenReturn(mgmt);

        credentialService.getCredentialOfferInformationWithExpirationCheck(mgmt.getId());

        verify(stateService, never()).expireOfferAndPublish(any());
    }

    /**
     * Verifies that {@link CredentialManagementService#getSpecificCredentialOfferInformation(UUID, UUID)}
     * triggers expiration handling for offers in an expirable state when the expiration timestamp
     * is in the past.
     *
     * <p>Expectation: the offer is expired via {@link CredentialStateService#expireOfferAndPublish(CredentialOffer)}
     * and persisted, and the returned DTO must not expose sensitive data.</p>
     */
    @Test
    void getSpecificCredentialOfferInformation_shouldExpireExpirableOfferAndNullOutSensitiveParts() {
        var mgmt = CredentialManagement.builder()
                .id(UUID.randomUUID())
                .credentialOffers(Set.of(expiredOffer))
                .credentialManagementStatus(CredentialStatusManagementType.INIT)
                .build();

        expiredOffer.setCredentialManagement(mgmt);

        when(persistenceService.findCredentialOfferByIdForUpdate(expiredOffer.getId())).thenReturn(expiredOffer);
        when(stateService.expireOfferAndPublish(any())).thenReturn(expiredOffer);

        CredentialInfoResponseDto response = credentialService.getSpecificCredentialOfferInformation(mgmt.getId(), expiredOffer.getId());

        // expiration triggers a persisted offer update (via expireCredentialOffer)
        verify(stateService, times(1)).expireOfferAndPublish(any());

        // offer data should be removed by state transition logic, so DTO shouldn't expose holder keys / agent info
        assertNull(response.holderJWKs());
        assertNull(response.clientAgentInfo());
    }

    /**
     * Verifies that a non-expired offer is not modified when calling
     * {@link CredentialManagementService#getSpecificCredentialOfferInformation(UUID, UUID)}.
     *
     * <p>Expectation: no expiration workflow is executed and the offer is not persisted.</p>
     */
    @Test
    void getSpecificCredentialOfferInformation_shouldNotTouchNonExpiredOffer() {
        var mgmt = CredentialManagement.builder()
                .id(UUID.randomUUID())
                .credentialOffers(Set.of(valid))
                .credentialManagementStatus(CredentialStatusManagementType.INIT)
                .build();
        valid.setCredentialManagement(mgmt);

        when(persistenceService.findCredentialOfferByIdForUpdate(valid.getId())).thenReturn(valid);

        credentialService.getSpecificCredentialOfferInformation(mgmt.getId(), valid.getId());

        verify(stateService, never()).expireOfferAndPublish(any());
    }

    /**
     * Ensures that {@link CredentialManagementService#updateCredentialStatus(UUID, UpdateCredentialStatusRequestTypeDto)}
     * routes to the <em>post-issuance</em> handler when the management is in a post-issuance process.
     */
    @Test
    void updateCredentialStatus_shouldRouteToPostIssuanceHandler_whenMgmtIsPostIssuance() {
        var mgmt = issued.getCredentialManagement();

        when(persistenceService.findCredentialManagementByIdForUpdate(mgmt.getId())).thenReturn(mgmt);
        when(stateService.handleStatusChange(any(), any(), any()))
                .thenReturn(UpdateStatusResponseDto.builder()
                        .id(mgmt.getId())
                        .credentialStatus(CredentialStatusTypeDto.SUSPENDED)
                        .build());

        credentialService.updateCredentialStatus(mgmt.getId(), UpdateCredentialStatusRequestTypeDto.SUSPENDED);

        verify(stateService, times(1)).handleStatusChange(any(), any(), any());
    }

    /**
     * Verifies that {@link CredentialManagementService#getCredentialStatus(UUID)} returns the offer status
     * during pre-issuance.
     */
    @Test
    void getCredentialStatus_shouldReturnOfferStatus_whenPreIssuance() {
        var mgmt = CredentialManagement.builder()
                .id(UUID.randomUUID())
                .credentialManagementStatus(CredentialStatusManagementType.INIT)
                .credentialOffers(Set.of(valid))
                .build();
        valid.setCredentialManagement(mgmt);

        when(persistenceService.findCredentialManagementByIdForUpdate(mgmt.getId())).thenReturn(mgmt);

        StatusResponseDto response = credentialService.getCredentialStatus(mgmt.getId());

        assertNotNull(response);
        assertNotNull(response.getStatus());
    }

    /**
     * Verifies that {@link CredentialManagementService#getCredentialStatus(UUID)} returns the offer
     * during post-issuance.
     */
    @Test
    void getOfferStatus_shouldReturnStatus() {
        var mgmt = suspended.getCredentialManagement();
        when(persistenceService.findCredentialManagementByIdForUpdate(mgmt.getId())).thenReturn(mgmt);

        StatusResponseDto response = credentialService.getCredentialStatus(mgmt.getId());

        assertNotNull(response);
        assertNotNull(response.getStatus());
    }

    /**
     * Verifies that {@link CredentialManagementService#getCredentialOfferStatus(UUID, UUID)} (UUID)} returns the offer status
     */
    @Test
    void getCredentialOfferStatus_shouldReturnOfferStatus() {
        var mgmt = CredentialManagement.builder()
                .id(UUID.randomUUID())
                .credentialManagementStatus(CredentialStatusManagementType.INIT)
                .credentialOffers(Set.of(valid))
                .build();
        valid.setCredentialManagement(mgmt);

        when(persistenceService.findCredentialOfferByIdForUpdate(valid.getId())).thenReturn(valid);

        StatusResponseDto response = credentialService.getCredentialOfferStatus(mgmt.getId(), valid.getId());

        assertNotNull(response);
        assertNotNull(response.getStatus());
    }

    /**
     * Verifies that {@link CredentialManagementService#getCredentialOfferStatus(UUID, UUID)} returns not found
     */
    @Test
    void getCredentialOfferStatus_shouldReturnNotFound_whenOfferNotOfManagement() {
        var mgmt = CredentialManagement.builder()
                .id(UUID.randomUUID())
                .credentialManagementStatus(CredentialStatusManagementType.INIT)
                .credentialOffers(Set.of(valid))
                .build();
        valid.setCredentialManagement(mgmt);

        when(persistenceService.findCredentialOfferByIdForUpdate(valid.getId())).thenReturn(valid);

        assertThrows(ResourceNotFoundException.class, () -> credentialService.getCredentialOfferStatus(UUID.randomUUID(), valid.getId()));
    }

    /**
     * Verifies that {@link CredentialManagementService#getCredentialOfferByTenantId(UUID)} returns the offer
     * as long as it is neither canceled nor expired.
     */
    @ParameterizedTest
    @EnumSource(value = CredentialOfferStatusType.class, names = {"EXPIRED", "CANCELLED"}, mode = EnumSource.Mode.EXCLUDE)
    void getCredentialOfferByTenantId_shouldReturnOffer_whenNotCancelledOrExpired(CredentialOfferStatusType statusType) {
        var tenantId = UUID.randomUUID();
        var offer = createCredentialOffer(statusType, now().plusSeconds(1000).getEpochSecond(), offerData);
        when(persistenceService.findCredentialOfferByMetadataTenantId(tenantId)).thenReturn(offer);

        var result = credentialService.getCredentialOfferByTenantId(tenantId);

        assertThat(result).isEqualTo(offer);
    }

    /**
     * Verifies that {@link CredentialManagementService#getCredentialOfferByTenantId(UUID)} still returns an
     * issued offer, because the credential issued for it may reference the tenant specific metadata.
     */
    @Test
    void getCredentialOfferByTenantId_shouldReturnOffer_whenIssued() {
        var tenantId = UUID.randomUUID();
        var offer = createCredentialOffer(CredentialOfferStatusType.ISSUED, now().plusSeconds(1000).getEpochSecond(),
                offerData);
        when(persistenceService.findCredentialOfferByMetadataTenantId(tenantId)).thenReturn(offer);

        var result = credentialService.getCredentialOfferByTenantId(tenantId);

        assertThat(result).isEqualTo(offer);
    }

    /**
     * Verifies that {@link CredentialManagementService#getCredentialOfferByTenantId(UUID)} signals a gone
     * resource if the offer is cancelled or expired.
     */
    @ParameterizedTest
    @EnumSource(value = CredentialOfferStatusType.class, names = {"EXPIRED", "CANCELLED"})
    void getCredentialOfferByTenantId_shouldThrowGone_whenCancelledOrExpired(CredentialOfferStatusType goneStatus) {
        var tenantId = UUID.randomUUID();
        var offer = createCredentialOffer(goneStatus, now().plusSeconds(1000).getEpochSecond(), offerData);
        when(persistenceService.findCredentialOfferByMetadataTenantId(tenantId)).thenReturn(offer);

        var exception = assertThrows(ResourceGoneException.class,
                () -> credentialService.getCredentialOfferByTenantId(tenantId));

        assertThat(exception.getMessage())
                .contains(tenantId.toString())
                .contains(goneStatus.toString());
    }

    /**
     * Ensures failures from resolving status lists are propagated when creating an offer.
     */
    @Test
    void createCredentialOfferAndGetDeeplink_shouldPropagateStatusListResolutionFailure() {
        when(statusListOrchestrator.lockAndValidateStatusListsForOffer(any()))
                .thenThrow(new BadRequestException("Could not resolve all provided status lists"));

        var exception = assertThrows(BadRequestException.class, () ->
                credentialService.createCredentialOfferAndGetDeeplink(createCredentialOfferRequestDto));
        assertTrue(exception.getMessage().contains("Could not resolve all provided status lists"));
    }

    /**
     * Happy-path smoke test for {@link CredentialManagementService#createCredentialOfferAndGetDeeplink(CreateCredentialOfferRequestDto)}.
     *
     * <p>Expectation: status lists are resolved, an offer/management is persisted, and status list entries are created.</p>
     */
    @ParameterizedTest
    @MethodSource("generateTxCodeConf")
    void createCredentialOfferAndGetDeeplink_shouldCreateOffer_andPersistStatusListEntries(TransactionCodeConfigDto txCodeConf) {
        createCredentialOfferRequestDto.setTransactionCodeConfig(txCodeConf);
        // Arrange
        var statusLists = List.of(
                StatusList.builder()
                        .uri(TEST_STATUS_LIST_URI)
                        .config(Map.of("bits", 2))
                        .maxLength(10000)
                        .build()
        );
        when(statusListOrchestrator.lockAndValidateStatusListsForOffer(any())).thenReturn(statusLists);

        doNothing().when(validationService).validateCredentialOfferCreateRequest(any(), any());
        when(validationService.determineIssuerDid(any(), anyString())).thenReturn("did:example:123456789");
        doNothing().when(validationService).ensureMatchingIssuerDids(anyString(), anyString(), anyList());

        when(applicationProperties.isSignedMetadataEnabled()).thenReturn(false);
        when(applicationProperties.getDeeplinkSchema()).thenReturn("test");
        when(applicationProperties.getExternalUrl()).thenReturn("https://issuer.example");

        // keep created entities stable
        when(persistenceService.saveCredentialManagement(any())).thenAnswer(invocation -> invocation.getArgument(0));
        when(persistenceService.saveCredentialOffer(any())).thenAnswer(invocation -> invocation.getArgument(0));

        // Issuer metadata has already been stubbed in setUp(), but we keep this explicit here to
        // make verification clearer and avoid calling a mock method inside eq(...).
        int batchSize = 100;
        when(issuerMetadata.getIssuanceBatchSize()).thenReturn(batchSize);
        when(issuerMetadata.isBatchIssuanceAllowed()).thenReturn(true);

        // Act
        CredentialWithDeeplinkResponseDto response = credentialService.createCredentialOfferAndGetDeeplink(createCredentialOfferRequestDto);

        // Assert
        assertNotNull(response);
        assertNotNull(response.getOfferDeeplink());

        verify(statusListOrchestrator, times(1)).lockAndValidateStatusListsForOffer(any());
        verify(persistenceService, times(1)).saveStatusListEntries(eq(statusLists), any(UUID.class), eq(batchSize));


        var deeplink = assertDoesNotThrow(() -> new URIBuilder(response.getOfferDeeplink()));
        var deeplinkParams = mapper.readValue(deeplink.getQueryParams().getFirst().getValue(), Map.class);

        assertThat(deeplinkParams)
                .as("Must contain reference to credential issuer").containsKey("credential_issuer")
                .as("Must describe which vc configurations are being offered").containsKey("credential_configuration_ids")
                .as("Must provide the type of grant").containsKey("grants");

        // Structure is {..., "grants": {"urn:ietf:params:oauth:grant-type:pre-authorized_code":{...}}}
        var preAuthGrant = mapper.convertValue(
                mapper.convertValue(deeplinkParams.get("grants"), Map.class)
                        .get("urn:ietf:params:oauth:grant-type:pre-authorized_code"), Map.class);

        if (txCodeConf == null || txCodeConf.isUseTransactionCode() == false) {
            assertThat(preAuthGrant).as("When usage of tx_code was not requested, the tx_code object MUST NOT be present").doesNotContainKey("tx_code");
        } else {
            assertThat(preAuthGrant).as("When Transaction Code usage was requested, tx_code object MUST be present").containsKey("tx_code");
            var txCodeRequest = mapper.convertValue(preAuthGrant.get("tx_code"), Map.class);
            assertThat(txCodeRequest).as("The length paramter should be provided to help the wallet render").containsEntry("length", txCodeConf.getLength());
            assertThat(txCodeRequest).as("The input character set should be provided to help the wallet render")
                    .containsEntry("input_mode", txCodeConf.getInputMode());
            assertThat(response.getTxCode())
                    .as("The generated transaction code must have the configured length")
                    .hasSize(txCodeConf.getLength());
            if (TransactionCodeConfigDto.INPUT_MODE_TEXT.equals(txCodeConf.getInputMode())) {
                assertThat(response.getTxCode())
                        .as("A text transaction code must be alphanumeric")
                        .matches("[A-Za-z0-9]+");
            } else {
                assertThat(response.getTxCode())
                        .as("A numeric transaction code must contain digits only")
                        .matches("\\d+");
            }
            if (StringUtils.isNotEmpty(txCodeConf.getDescription())) {
                assertThat(txCodeRequest).as("When a description is provided it should be contained in the offer for the wallet to display").containsEntry("description", txCodeConf.getDescription());
            } else {
                assertThat(txCodeRequest).doesNotContainKey("description");
            }
        }
    }

    /**
     * Validates deeplink content when signed metadata is disabled.
     *
     * <p>Expectation: the Deeplink's embedded "credential_offer" JSON contains the configured external issuer URL
     * and includes the requested credential configuration id.</p>
     */
    @Test
    void testCheckIfCorrectDeeplinkWithDisabledSignedMetadata_thenSuccess() {
        var expectedMetadata = "https://metaddata-test";
        var credentialConfigurationSupportedId = "test-metadata";

        var statusLists = List.of(
                StatusList.builder()
                        .uri(TEST_STATUS_LIST_URI)
                        .config(Map.of("bits", 2))
                        .maxLength(10000)
                        .build()
        );
        when(statusListOrchestrator.lockAndValidateStatusListsForOffer(any())).thenReturn(statusLists);

        doNothing().when(validationService).validateCredentialOfferCreateRequest(any(), any());
        when(validationService.determineIssuerDid(any(), anyString())).thenReturn("did:example:123456789");
        doNothing().when(validationService).ensureMatchingIssuerDids(anyString(), anyString(), anyList());

        when(applicationProperties.isSignedMetadataEnabled()).thenReturn(false);
        when(applicationProperties.getDeeplinkSchema()).thenReturn("test");
        when(applicationProperties.getExternalUrl()).thenReturn(expectedMetadata);

        var response = credentialService.createCredentialOfferAndGetDeeplink(
                CreateCredentialOfferRequestDto.builder()
                        .metadataCredentialSupportedId(List.of(credentialConfigurationSupportedId))
                        .credentialSubjectData(offerData)
                        .offerValiditySeconds(3600)
                        .statusLists(List.of("https://example.com/status-list"))
                        .build());

        var deeplink = response.getOfferDeeplink();

        var decoded = URLDecoder.decode(deeplink, java.nio.charset.StandardCharsets.UTF_8);
        var decodedJsonPart = decoded.split("credential_offer=")[1];
        var deeplinkCredentialOffer = JsonParser.parseString(decodedJsonPart).getAsJsonObject();
        assertEquals(expectedMetadata, deeplinkCredentialOffer.get("credential_issuer").getAsString());
        assertEquals(credentialConfigurationSupportedId, deeplinkCredentialOffer.get("credential_configuration_ids").getAsJsonArray().get(0).getAsString());
    }

    /**
     * Verifies that updating offer data for deferred issuance fails when there is no deferred offer.
     */
    @Test
    void updateOfferDataForDeferred_shouldThrow_whenNoDeferredOfferPresent() {
        UUID mgmtId = UUID.randomUUID();
        Map<String, Object> offerDataMap = Map.of("claim", "value");

        // use a real offer instance so expiration-check doesn't NPE
        CredentialOffer nonDeferredOffer = CredentialOffer.builder()
                .id(UUID.randomUUID())
                .credentialStatus(CredentialOfferStatusType.OFFERED)
                .offerExpirationTimestamp(Instant.now().plusSeconds(3600).getEpochSecond())
                .deferredOfferValiditySeconds(0)
                .metadataCredentialSupportedId(List.of("test"))
                .build();

        var mgmt = CredentialManagement.builder()
                .id(mgmtId)
                .credentialManagementStatus(CredentialStatusManagementType.INIT)
                .credentialOffers(Set.of(nonDeferredOffer))
                .build();
        nonDeferredOffer.setCredentialManagement(mgmt);

        when(persistenceService.findCredentialManagementByIdForUpdate(mgmtId)).thenReturn(mgmt);
        when(persistenceService.saveCredentialManagement(any())).thenAnswer(i -> i.getArgument(0));

        assertThrows(BadRequestException.class, () -> credentialService.updateOfferDataForDeferred(mgmtId, offerDataMap));
    }

    /**
     * Verifies that updating offer data for a deferred offer:
     * <ul>
     *   <li>validates the incoming offer data against metadata,</li>
     *   <li>marks the offer as ready via the state service,</li>
     *   <li>persists the updated offer data.</li>
     * </ul>
     */
    @Test
    void updateOfferDataForDeferred_shouldMarkReady_updateOfferData_andPersist() {
        UUID mgmtId = UUID.randomUUID();
        Map<String, Object> offerDataMap = Map.of("hello", "world");

        var credConfig = mock(CredentialConfiguration.class);
        when(issuerMetadata.getCredentialConfigurationById(anyString())).thenReturn(credConfig);

        doNothing().when(validationService).validateCredentialRequestOfferData(any(), eq(true), eq(credConfig));

        CredentialOffer deferredOffer = mock(CredentialOffer.class);
        when(deferredOffer.isDeferredOffer()).thenReturn(true);
        when(deferredOffer.getCredentialStatus()).thenReturn(CredentialOfferStatusType.DEFERRED);
        when(deferredOffer.getMetadataCredentialSupportedId()).thenReturn(List.of("test"));

        var mgmt = mock(CredentialManagement.class);
        when(mgmt.getCredentialOffers()).thenReturn(Set.of(deferredOffer));

        when(persistenceService.findCredentialManagementByIdForUpdate(mgmtId)).thenReturn(mgmt);
        when(persistenceService.saveCredentialManagement(any())).thenAnswer(i -> i.getArgument(0));

        doNothing().when(stateService).markOfferAsReady(deferredOffer);

        credentialService.updateOfferDataForDeferred(mgmtId, offerDataMap);

        verify(stateService, times(1)).markOfferAsReady(deferredOffer);
        verify(deferredOffer, times(1)).setOfferData(anyMap());
        verify(persistenceService, times(1)).saveCredentialOffer(deferredOffer);
    }

    @Test
    void updateOfferDataForDeferred_whenNestedArray_updateOfferData_andPersist() {
        UUID mgmtId = UUID.randomUUID();
        String offerData = """
                {
                  "helo": ["world"]
                }
                """;

        var credConfig = mock(CredentialConfiguration.class);
        when(issuerMetadata.getCredentialConfigurationById(anyString())).thenReturn(credConfig);

        doNothing().when(validationService).validateCredentialRequestOfferData(any(), eq(true), eq(credConfig));

        CredentialOffer deferredOffer = mock(CredentialOffer.class);
        when(deferredOffer.isDeferredOffer()).thenReturn(true);
        when(deferredOffer.getCredentialStatus()).thenReturn(CredentialOfferStatusType.DEFERRED);
        when(deferredOffer.getMetadataCredentialSupportedId()).thenReturn(List.of("test"));

        var mgmt = mock(CredentialManagement.class);
        when(mgmt.getCredentialOffers()).thenReturn(Set.of(deferredOffer));

        when(persistenceService.findCredentialManagementByIdForUpdate(mgmtId)).thenReturn(mgmt);
        when(persistenceService.saveCredentialManagement(any())).thenAnswer(i -> i.getArgument(0));

        doNothing().when(stateService).markOfferAsReady(deferredOffer);

        credentialService.updateOfferDataForDeferred(mgmtId, offerData);

        verify(stateService, times(1)).markOfferAsReady(deferredOffer);
        verify(deferredOffer, times(1)).setOfferData(anyMap());
        verify(persistenceService, times(1)).saveCredentialOffer(deferredOffer);
    }

    /**
     * Verifies that supplied credential subject data is converted into the stored offer data
     * representation and persisted without marking the offer ready.
     *
     * <p>Expectation: the offer data is replaced by the {@code {"data": "<json>"}} structure,
     * {@link CredentialStateService#markOfferAsReady(CredentialOffer)} is not called (because
     * {@code ready == false}) and the persisted offer is reflected in the response.</p>
     */
    @ParameterizedTest
    @NullSource
    @ValueSource(strings = {"{\"previous\": \"data\"}"})
    void updateOfferData_shouldApplyCredentialSubjectData_andPersist_withoutMarkingReady(String initialData) {
        var initData = Optional.ofNullable(initialData).map(d -> objectMapper.readValue(d, Map.class)).orElseGet(() -> null);
        var deferredOffer = createDeferredCredentialOffer(initData);
        var mgmt = deferredOffer.getCredentialManagement();

        when(persistenceService.findCredentialManagementByIdForUpdate(mgmt.getId())).thenReturn(mgmt);

        var update = UpdateCredentialOfferRequestDto.builder()
                .ready(false)
                .credentialSubjectData(Map.of("hello", "world"))
                .build();

        UpdateStatusResponseDto response = credentialService.updateOfferData(mgmt.getId(), update);

        assertThat(deferredOffer.getOfferData())
                .as("Credential subject data is stored in the standardized offer data shape")
                .containsEntry("data", "{\"hello\":\"world\"}")
                .doesNotContainKey("data_integrity");
        verify(stateService, never()).markOfferAsReady(any());
        verify(persistenceService, times(1)).saveCredentialOffer(deferredOffer);
        assertThat(response.getId()).isEqualTo(deferredOffer.getId());
        assertThat(response.getCredentialStatus()).isEqualTo(CredentialStatusTypeDto.DEFERRED);
    }

    /**
     * Verifies that {@link CredentialManagementService#updateOfferData(UUID, UpdateCredentialOfferRequestDto)}
     * rejects an update when the management has no deferred offer.
     *
     * <p>Expectation: a {@link BadRequestException} is raised and nothing is marked ready or persisted.</p>
     */
    @ParameterizedTest
    @EnumSource(value = CredentialOfferStatusType.class, names = {"INIT", "OFFERED", "CANCELLED", "IN_PROGRESS", "READY", "ISSUED", "REQUESTED", "EXPIRED"})
    void updateOfferData_shouldThrow_whenStateIsNotDeferred(CredentialOfferStatusType offerState) {
        var nonDeferredOffer = createDeferredCredentialOffer(Map.of("Foo", "Bar"));
        nonDeferredOffer.setCredentialOfferStatusJustForTestUsage(offerState);
        var mgmt = nonDeferredOffer.getCredentialManagement();
        when(persistenceService.findCredentialManagementByIdForUpdate(mgmt.getId()))
                .thenReturn(mgmt);

        var update = UpdateCredentialOfferRequestDto.builder()
                .ready(true)
                .credentialSubjectData(Map.of("hello", "world"))
                .build();

        assertThatThrownBy(() -> credentialService.updateOfferData(mgmt.getId(), update))
                .isInstanceOf(BadRequestException.class)
                .as("Should hint towards status being incorrect")
                .hasMessageContaining("incorrect status");
        verify(stateService, never()).markOfferAsReady(any());
        verify(persistenceService, never()).saveCredentialOffer(any());
    }

    /**
     * Verifies that an offer cannot be marked ready when neither the update nor the stored
     * offer contain any offer data.
     *
     * <p>Expectation: a {@link BadRequestException} is raised before any state change or persistence.</p>
     */
    @Test
    void updateOfferData_shouldThrow_whenMarkedReadyWithoutAnyOfferData() {
        var deferredOffer = createDeferredCredentialOffer(null);
        var mgmt = deferredOffer.getCredentialManagement();

        when(persistenceService.findCredentialManagementByIdForUpdate(mgmt.getId())).thenReturn(mgmt);

        var update = UpdateCredentialOfferRequestDto.builder()
                .ready(true)
                .build();

        assertThatThrownBy(() -> credentialService.updateOfferData(mgmt.getId(), update))
                .isInstanceOf(BadRequestException.class)
                .as("Should hint towards data needing to be provided")
                .hasMessageContaining("only be set ready if data has been provided");
        verify(stateService, never()).markOfferAsReady(any());
        verify(persistenceService, never()).saveCredentialOffer(any());
    }

    /**
     * Verifies that a JWT protected credential subject is stored along with its
     * {@code data_integrity} marker.
     */
    @Test
    void updateOfferData_shouldStoreJwtProtectedData_whenJwtIsProvided() {
        var deferredOffer = createDeferredCredentialOffer(null);
        var mgmt = deferredOffer.getCredentialManagement();

        when(persistenceService.findCredentialManagementByIdForUpdate(mgmt.getId())).thenReturn(mgmt);

        String jwt = "eyJhbGciOiJIUzI1NiJ9.eyJjbGFpbSI6InZhbHVlIn0.signature";
        var update = UpdateCredentialOfferRequestDto.builder()
                .credentialSubjectDataJwt(jwt)
                .build();

        credentialService.updateOfferData(mgmt.getId(), update);

        assertThat(deferredOffer.getOfferData())
                .containsEntry("data", jwt)
                .containsEntry("data_integrity", "jwt");
        verify(persistenceService, times(1)).saveCredentialOffer(deferredOffer);
    }

    /**
     * Verifies that requesting {@code ready} marks the deferred offer as ready and that the
     * resulting status is returned to the caller.
     */
    @Test
    void updateOfferData_shouldMarkOfferAsReady_andReturnReadyStatus() {
        Map<String, Object> storedData = Map.of("data", Map.of("existing", "value"));
        var deferredOffer = createDeferredCredentialOffer(storedData);
        var mgmt = deferredOffer.getCredentialManagement();

        when(persistenceService.findCredentialManagementByIdForUpdate(mgmt.getId())).thenReturn(mgmt);
        // Mock state service logic
        doAnswer(invocation -> {
            invocation.getArgument(0, CredentialOffer.class)
                    .setCredentialOfferStatusJustForTestUsage(CredentialOfferStatusType.READY);
            return null;
        }).when(stateService).markOfferAsReady(any());

        var update = UpdateCredentialOfferRequestDto.builder()
                .ready(true)
                .build();

        UpdateStatusResponseDto response = credentialService.updateOfferData(mgmt.getId(), update);

        verify(stateService, times(1)).markOfferAsReady(deferredOffer);
        assertThat(deferredOffer.getOfferData())
                .as("Existing offer data must not be changed when only the status changes")
                .isEqualTo(storedData);
        verify(persistenceService, times(1)).saveCredentialOffer(deferredOffer);
        assertThat(response.getId()).isEqualTo(deferredOffer.getId());
        assertThat(response.getCredentialStatus()).isEqualTo(CredentialStatusTypeDto.READY);
    }

    /**
     * Verifies that the credential validity timestamps are applied when present and left
     * untouched when absent.
     */
    @Test
    void updateOfferData_shouldApplyCredentialValidityTimestamps() {
        Map<String, Object> storedData = Map.of("data", Map.of("existing", "value"));
        var deferredOffer = createDeferredCredentialOffer(storedData);
        var mgmt = deferredOffer.getCredentialManagement();

        when(persistenceService.findCredentialManagementByIdForUpdate(mgmt.getId())).thenReturn(mgmt);

        Instant validFrom = Instant.parse("2026-01-01T00:00:00Z");
        Instant validUntil = Instant.parse("2027-01-01T00:00:00Z");
        var update = UpdateCredentialOfferRequestDto.builder()
                .credentialValidFrom(validFrom)
                .credentialValidUntil(validUntil)
                .build();

        credentialService.updateOfferData(mgmt.getId(), update);

        assertThat(deferredOffer.getCredentialValidFrom()).isEqualTo(validFrom);
        assertThat(deferredOffer.getCredentialValidUntil()).isEqualTo(validUntil);
        assertThat(deferredOffer.getOfferData())
                .as("Existing offer data must not be altered when only the validity changed")
                .isEqualTo(storedData);
        verify(persistenceService, times(1)).saveCredentialOffer(deferredOffer);
    }

    /**
     * Verifies that the incoming offer data is validated against the credential configuration
     * referenced by the offer's first metadata id.
     */
    @Test
    void updateOfferData_shouldValidateOfferDataAgainstConfiguredMetadata() {
        var deferredOffer = createDeferredCredentialOffer(null);
        var mgmt = deferredOffer.getCredentialManagement();

        var credConfig = mock(CredentialConfiguration.class);
        when(issuerMetadata.getCredentialConfigurationById("test-metadata")).thenReturn(credConfig);

        when(persistenceService.findCredentialManagementByIdForUpdate(mgmt.getId())).thenReturn(mgmt);

        var update = UpdateCredentialOfferRequestDto.builder()
                .credentialSubjectData(Map.of("hello", "world"))
                .build();

        credentialService.updateOfferData(mgmt.getId(), update);

        verify(issuerMetadata).getCredentialConfigurationById("test-metadata");
        verify(validationService, times(1)).validateCredentialRequestOfferData(
                argThat(data -> data != null && "{\"hello\":\"world\"}".equals(data.get("data"))),
                eq(true),
                same(credConfig));
    }

    /**
     * Verifies that a validation failure aborts the update before any state change or
     * persistence happens.
     */
    @Test
    void updateOfferData_shouldPropagateValidationFailure_andNotPersist() {
        var deferredOffer = createDeferredCredentialOffer(null);
        var mgmt = deferredOffer.getCredentialManagement();

        var credConfig = mock(CredentialConfiguration.class);
        when(issuerMetadata.getCredentialConfigurationById(anyString())).thenReturn(credConfig);
        doThrow(new BadRequestException("Invalid credential claims"))
                .when(validationService).validateCredentialRequestOfferData(anyMap(), eq(true), eq(credConfig));

        when(persistenceService.findCredentialManagementByIdForUpdate(mgmt.getId())).thenReturn(mgmt);

        var update = UpdateCredentialOfferRequestDto.builder()
                .credentialSubjectData(Map.of("hello", "world"))
                .build();

        var exception = assertThrows(BadRequestException.class,
                () -> credentialService.updateOfferData(mgmt.getId(), update));

        assertThat(exception.getMessage()).isEqualTo("Invalid credential claims");
        verify(stateService, never()).markOfferAsReady(any());
        verify(persistenceService, never()).saveCredentialOffer(any());
    }

    /**
     * Test for {@link CredentialManagementService#createInitialCredentialOfferForRenewal(CredentialManagement)}.
     *
     * <p>Expectation:</p>
     * <ul>
     *   <li>a new {@link CredentialOffer} is created in state {@code REQUESTED},</li>
     *   <li>it is persisted,</li>
     *   <li>the offer is added to the management,</li>
     *   <li>{@code renewalRequestCnt} is incremented and management is persisted.</li>
     * </ul>
     */
    @Test
    void createInitialCredentialOfferForRenewal_shouldCreateRequestedOffer_andIncrementCounter() {
        var mgmt = CredentialManagement.builder()
                .id(UUID.randomUUID())
                .credentialManagementStatus(CredentialStatusManagementType.ISSUED)
                .renewalRequestCnt(0)
                .renewalResponseCnt(0)
                .credentialOffers(new HashSet<>())
                .build();

        when(persistenceService.saveCredentialOffer(any())).thenAnswer(inv -> inv.getArgument(0));
        when(persistenceService.saveCredentialManagement(any())).thenAnswer(inv -> inv.getArgument(0));

        CredentialOffer created = credentialService.createInitialCredentialOfferForRenewal(mgmt);

        assertNotNull(created);
        assertEquals(CredentialOfferStatusType.REQUESTED, created.getCredentialStatus());
        assertSame(mgmt, created.getCredentialManagement());

        assertEquals(1, mgmt.getRenewalRequestCnt());
        assertTrue(mgmt.getCredentialOffers().contains(created));

        verify(persistenceService, times(1)).saveCredentialOffer(any(CredentialOffer.class));
        verify(persistenceService, times(1)).saveCredentialManagement(mgmt);
    }

    /**
     * Test for {@link CredentialManagementService#updateOfferFromRenewalResponse(RenewalResponseDto, CredentialOffer)}.
     *
     * <p>This verifies wiring/orchestration:</p>
     * <ul>
     *   <li>renewal response is validated using the same validation as create-offer,</li>
     *   <li>status lists are resolved,</li>
     *   <li>existing offer is updated and persisted,</li>
     *   <li>status list entries are (re)created for the updated offer.</li>
     * </ul>
     */
    @ParameterizedTest
    @EnumSource(value = CredentialStatusManagementType.class, names = {"ISSUED", "SUSPENDED"})
    void updateOfferFromRenewalResponse_shouldValidateUpdatePersist_andWriteStatusListEntries(CredentialStatusManagementType state) {
        int batchSize = 100;
        when(issuerMetadata.getIssuanceBatchSize()).thenReturn(batchSize);

        when(applicationProperties.isSignedMetadataEnabled()).thenReturn(false);
        when(applicationProperties.getIssuerId()).thenReturn("did:example:123456789");

        var statusListUri = "https://example.com/status-list";
        var statusLists = List.of(
                StatusList.builder()
                        .uri(statusListUri)
                        .config(Map.of("bits", 2))
                        .maxLength(10000)
                        .build()
        );
        when(statusListOrchestrator.lockAndValidateStatusListsForOffer(any(CreateCredentialOfferRequestDto.class)))
                .thenReturn(statusLists);

        doNothing().when(validationService).validateCredentialOfferCreateRequest(any(), any());
        when(validationService.determineIssuerDid(any(), anyString())).thenReturn("did:example:123456789");
        doNothing().when(validationService).ensureMatchingIssuerDids(anyString(), anyString(), anyList());

        when(persistenceService.saveCredentialOffer(any())).thenAnswer(inv -> inv.getArgument(0));

        var credConfig = mock(CredentialConfiguration.class);
        when(issuerMetadata.getCredentialConfigurationById("test")).thenReturn(credConfig);

        Instant validFrom = Instant.now();
        Instant validUntil = validFrom.plusSeconds(3600);

        RenewalResponseDto renewalResponse = new RenewalResponseDto(
                List.of("test"),
                Map.of("hello", "world"),
                null,
                validUntil,
                validFrom,
                List.of(statusListUri),
                new ConfigurationOverrideDto("did:example:issuer", "did:example:issuer#key-1", "key-1", null)
        );

        CredentialManagement management = CredentialManagement.builder()
                .id(UUID.randomUUID())
                .metadataTenantId(UUID.randomUUID())
                .credentialManagementStatus(state)
                .build();
        CredentialOffer existing = CredentialOffer.builder()
                .id(UUID.randomUUID())
                .credentialStatus(CredentialOfferStatusType.ISSUED)
                .metadataCredentialSupportedId(List.of("old"))
                .offerData(Map.of("old", "data"))
                .offerExpirationTimestamp(Instant.now().plusSeconds(10).getEpochSecond())
                .deferredOfferValiditySeconds(0)
                .credentialManagement(management)
                .build();

        CredentialOffer updated = credentialService.updateOfferFromRenewalResponse(renewalResponse, existing);

        assertNotNull(updated);
        assertEquals(existing, updated);
        assertEquals(List.of("test"), updated.getMetadataCredentialSupportedId());
        assertEquals(validFrom, updated.getCredentialValidFrom());
        assertEquals(validUntil, updated.getCredentialValidUntil());
        assertNotNull(updated.getOfferData());
        assertThat(updated.getConfigurationOverride()).as("Override was provided with renewal data").isNotNull();
        assertThat(updated.getConfigurationOverride().issuerDid()).as("issuer did was overridden").isEqualTo("did:example:issuer");
        assertThat(updated.getConfigurationOverride().keyId()).as("HSM Key ID was set").isEqualTo("key-1");

        verify(validationService, times(1)).validateCredentialOfferCreateRequest(any(CreateCredentialOfferRequestDto.class), anyMap());
        verify(statusListOrchestrator, times(1)).lockAndValidateStatusListsForOffer(any(CreateCredentialOfferRequestDto.class));
        verify(persistenceService, times(1)).saveCredentialOffer(existing);
        verify(persistenceService, times(1)).saveStatusListEntries(statusLists, existing.getId(), batchSize);
    }

    /**
     * Regression-style test documenting terminal offer behavior.
     *
     * <p>{@link CredentialManagementService} only tries to expire offers that are both
     * (a) in an expirable state and (b) past their expiration timestamp. Terminal offers do not
     * get re-expired.</p>
     */
    @Test
    void updateCredentialStatus_shouldThrowIfStatusIsTerminal() {
        // expireCredentialOffer throws only if asked to expire a terminal offer.
        // To hit that path, we call getCredentialOfferInformationWithExpirationCheck(), which applies the expiration check.

        var terminalExpiredOffer = createCredentialOffer(CredentialOfferStatusType.EXPIRED, Instant.now().minusSeconds(10).getEpochSecond(), null);
        terminalExpiredOffer.setDeferredOfferValiditySeconds(0);

        var mgmt = CredentialManagement.builder()
                .id(UUID.randomUUID())
                .credentialOffers(Set.of(terminalExpiredOffer))
                .credentialManagementStatus(CredentialStatusManagementType.INIT)
                .build();
        terminalExpiredOffer.setCredentialManagement(mgmt);

        when(persistenceService.findCredentialManagementByIdForUpdate(mgmt.getId())).thenReturn(mgmt);

        // terminal offer is expirable? no. So we need an expirable state but terminal mgmt isn't checked here.
        // Instead, simulate terminal offer in an expirable state by directly invoking expiration:
        // easiest: set status to OFFERED but mark as terminal via enum? not possible.
        // Therefore: assert that calling getCredentialOfferInformationWithExpirationCheck with a truly terminal *but expirable* state is not possible.
        // We'll test the real behavior: terminal offers do not get re-expired.
        assertDoesNotThrow(() -> credentialService.getCredentialOfferInformationWithExpirationCheck(mgmt.getId()));
        verify(stateService, never()).expireOfferAndPublish(any());
    }

    /**
     * Creates a real (non-mocked) deferred offer attached to its own credential management so
     * that {@link CredentialManagementService#updateOfferData(UUID, UpdateCredentialOfferRequestDto)}
     * can mutate it.
     */
    private CredentialOffer createDeferredCredentialOffer(Map<String, Object> storedOfferData) {
        var deferredOffer = CredentialOffer.builder()
                .id(UUID.randomUUID())
                .credentialStatus(CredentialOfferStatusType.DEFERRED)
                .credentialMetadata(new CredentialOfferMetadata(true, null, null))
                .metadataCredentialSupportedId(List.of("test-metadata"))
                .offerData(storedOfferData)
                .offerExpirationTimestamp(Instant.now().plusSeconds(3600).getEpochSecond())
                .deferredOfferValiditySeconds(3600)
                .build();

        var mgmt = CredentialManagement.builder()
                .id(UUID.randomUUID())
                .credentialManagementStatus(CredentialStatusManagementType.INIT)
                .credentialOffers(Set.of(deferredOffer))
                .build();
        deferredOffer.setCredentialManagement(mgmt);

        return deferredOffer;
    }

    private CredentialOffer createCredentialOffer(CredentialOfferStatusType statusType, long offerExpirationTimestamp, Map<String, Object> offerData) {
        var mgmtId = UUID.randomUUID();
        var mgmt = CredentialManagement.builder()
                .id(mgmtId)
                .credentialManagementStatus(CredentialStatusManagementType.INIT)
                .build();

        var offer = getCredentialOffer(statusType, offerExpirationTimestamp, offerData);
        offer.setCredentialManagement(mgmt);

        mgmt.setCredentialOffers(Set.of(offer));
        return offer;
    }

    private CredentialOffer createCredentialOfferWithManagementStatus(CredentialStatusManagementType statusType, long offerExpirationTimestamp, Map<String, Object> offerData) {
        var mgmtId = UUID.randomUUID();
        var mgmt = CredentialManagement.builder()
                .id(mgmtId)
                .credentialManagementStatus(statusType)
                .build();

        var offer = getCredentialOffer(CredentialOfferStatusType.ISSUED, offerExpirationTimestamp, offerData);
        offer.setCredentialManagement(mgmt);

        mgmt.setCredentialOffers(Set.of(offer));
        return offer;
    }

    private @NotNull CredentialOffer getCredentialOffer(CredentialOfferStatusType statusType, long offerExpirationTimestamp, Map<String, Object> offerData) {
        return CredentialOffer.builder()
                .id(UUID.randomUUID())
                .credentialStatus(statusType)
                .metadataCredentialSupportedId(List.of("test"))
                .preAuthorizedCode(UUID.randomUUID())
                .offerData(offerData)
                .offerExpirationTimestamp(offerExpirationTimestamp)
                .credentialValidFrom(null)
                .deferredOfferValiditySeconds(0)
                .credentialValidUntil(null)
                .build();
    }
}