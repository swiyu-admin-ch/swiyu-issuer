package ch.admin.bj.swiyu.issuer.service.management;

import ch.admin.bj.swiyu.issuer.common.config.ApplicationProperties;
import ch.admin.bj.swiyu.issuer.common.exception.BadRequestException;
import ch.admin.bj.swiyu.issuer.common.exception.ResourceGoneException;
import ch.admin.bj.swiyu.issuer.common.exception.ResourceNotFoundException;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.*;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.statemachine.CredentialStateMachineConfig;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.statemachine.CredentialStateMachineConfig.CredentialManagementEvent;
import ch.admin.bj.swiyu.issuer.domain.openid.metadata.IssuerMetadata;
import ch.admin.bj.swiyu.issuer.dto.CredentialManagementDto;
import ch.admin.bj.swiyu.issuer.dto.credentialoffer.CreateCredentialOfferRequestDto;
import ch.admin.bj.swiyu.issuer.dto.credentialoffer.CredentialInfoResponseDto;
import ch.admin.bj.swiyu.issuer.dto.credentialoffer.CredentialWithDeeplinkResponseDto;
import ch.admin.bj.swiyu.issuer.dto.credentialoffer.TransactionCodeConfigDto;
import ch.admin.bj.swiyu.issuer.dto.credentialoffer.UpdateCredentialOfferRequestDto;
import ch.admin.bj.swiyu.issuer.dto.credentialofferstatus.StatusResponseDto;
import ch.admin.bj.swiyu.issuer.dto.credentialofferstatus.UpdateCredentialStatusRequestTypeDto;
import ch.admin.bj.swiyu.issuer.dto.credentialofferstatus.UpdateStatusResponseDto;
import ch.admin.bj.swiyu.issuer.dto.renewal.RenewalResponseDto;
import ch.admin.bj.swiyu.issuer.service.CredentialOfferExpirationService;
import ch.admin.bj.swiyu.issuer.service.CredentialStateService;
import ch.admin.bj.swiyu.issuer.service.offer.CredentialOfferMapper;
import ch.admin.bj.swiyu.issuer.service.offer.CredentialOfferValidationService;
import ch.admin.bj.swiyu.issuer.service.persistence.CredentialPersistenceService;
import ch.admin.bj.swiyu.issuer.service.statuslist.StatusListOrchestrator;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.jspecify.annotations.NonNull;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.CollectionUtils;
import tools.jackson.core.JacksonException;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static ch.admin.bj.swiyu.issuer.domain.credentialoffer.CredentialOffer.readOfferData;
import static ch.admin.bj.swiyu.issuer.service.management.CredentialManagementMapper.*;
import static ch.admin.bj.swiyu.issuer.service.offer.CredentialOfferMapper.*;
import static ch.admin.bj.swiyu.issuer.service.offer.CredentialOfferMapper.toUpdateStatusResponseDto;
import static ch.admin.bj.swiyu.issuer.service.statusregistry.StatusResponseMapper.toStatusResponseDto;

/**
 * Service responsible for coordinating credential management operations.
 *
 * <p>
 * This service acts as a facade, orchestrating calls to specialized services
 * for validation, state management, persistence, and status list operations.
 * </p>
 */
@Service
@Slf4j
@RequiredArgsConstructor
public class CredentialManagementService {

    private final IssuerMetadata issuerMetadata;
    private final ApplicationProperties applicationProperties;

    private final CredentialOfferValidationService validationService;
    private final CredentialStateService stateService;
    private final CredentialOfferExpirationService expirationService;
    private final CredentialPersistenceService persistenceService;
    private final StatusListOrchestrator statusListOrchestrator;
    private final ObjectMapper objectMapper;
    private final SecureRandom secureRandom = new SecureRandom();

    /**
     * Validates that only READY event is allowed in INIT state of credential
     * management.
     *
     * @param offerEvent the credential offer event being processed
     * @param mgmt       the credential management instance to check
     * @throws IllegalStateException if a {@code READY} event is requested while
     *                               the management object is not in the
     *                               {@code INIT} state
     */
    private static void validateReadyOnlyInInit(CredentialStateMachineConfig.CredentialOfferEvent offerEvent,
                                                CredentialManagement mgmt) {
        if (offerEvent == CredentialStateMachineConfig.CredentialOfferEvent.READY
                && mgmt.getCredentialManagementStatus() != CredentialStatusManagementType.INIT) {
            throw new IllegalStateException(
                    "Only READY status is allowed in INIT state of credential management. Just " +
                            "in deferred offer scenario. In this case, the management status should still be in INIT.");
        }
    }

    /**
     * Validates that the issuance process is not skipped during a credential
     * management status transition.
     * <p>
     * Throws an {@link IllegalStateException} if an ISSUE event is requested while
     * the management object is not yet in
     * the ISSUED state. This ensures that the credential issuance process cannot be
     * bypassed and enforces correct state transitions.
     *
     * @param managementEvent the management event to process (must not be null)
     * @param mgmt            the credential management object to check (must not be
     *                        null)
     * @throws IllegalStateException if an ISSUE event is attempted before the
     *                               management object is in ISSUED state
     */
    private static void validateIssuanceNotSkipped(CredentialManagementEvent managementEvent,
                                                   CredentialManagement mgmt) {
        if (managementEvent == CredentialManagementEvent.ISSUE && !mgmt.getCredentialManagementStatus().isIssued()) {
            throw new IllegalStateException("Issuance process may not be skipped");
        }
    }

    /**
     * Validate that when the requested new management status is READY:
     * - There is at least one credential offer in the associated management object
     * that is either DEFERRED or already READY.
     * - The selected offer contains non-empty offer data (credential subject data).
     * This prevents transitioning the management object to READY when no deferred
     * offer exists or when the deferred offer has not been populated with required
     * subject data.
     *
     * @param mgmt               the credential management containing offers to validate
     * @param requestedNewStatus the requested management status transition
     * @throws BadRequestException   if no DEFERRED or READY offer exists
     * @throws IllegalStateException if the found offer has empty offer data
     */
    private static void validateSubjectDataSet(CredentialManagement mgmt,
                                               UpdateCredentialStatusRequestTypeDto requestedNewStatus) {
        if (requestedNewStatus.equals(UpdateCredentialStatusRequestTypeDto.READY)) {

            // Find at least one offer that is appropriate for readiness (deferred or already ready)
            var offer = mgmt.getCredentialOffers().stream()
                    .filter(o -> o.getCredentialStatus() == CredentialOfferStatusType.DEFERRED || o.getCredentialStatus() == CredentialOfferStatusType.READY)
                    .findFirst()
                    .orElseThrow(() -> new BadRequestException(
                            "At least one offer must be set to deferred to set the credential management to ready"));

            // Ensure the offer actually contains subject data before allowing READY transition
            if (offer.getOfferData().isEmpty()) {
                throw new IllegalStateException("Offer cannot be set to ready without offer data");
            }
        }
    }

    /**
     * Retrieve public information about a credential offer.
     *
     * <p>
     * This method will check the credential's expiration and update its state if
     * necessary
     * (hence the method is not read-only). It also constructs the deeplink
     * representation
     * of the offer and maps the result to a DTO suitable for clients.
     * </p>
     *
     * @param managementId the id of the management object
     * @return a {@link CredentialManagementDto} containing credential offer
     * information and a deeplink
     * @throws ResourceNotFoundException if no credential with the given id exists
     */
    @Transactional
    public CredentialManagementDto getCredentialOfferInformationWithExpirationCheck(UUID managementId) {
        var mgmt = getCredentialManagementWithExpirationCheck(managementId);
        try {
            return toCredentialManagementDto(applicationProperties, mgmt, mgmt.getCredentialOffers());
        } catch (JacksonException e) {
            throw new IllegalStateException("Failed to parse management object with DPoP key", e);
        }
    }

    /**
     * Retrieve public information about a specific credential offer.
     *
     * <p>
     * This method will check the credential's expiration and update its state if
     * necessary
     * (hence the method is not read-only). It also constructs the deeplink
     * representation
     * of the offer and maps the result to a DTO suitable for clients.
     * </p>
     *
     * @param managementId the id of the management object
     * @param offerId      the id of the offer object
     * @return a {@link CredentialInfoResponseDto} containing credential offer
     * information and a deeplink
     * @throws ResourceNotFoundException if no credential with the given id exists
     */
    @Transactional
    public CredentialInfoResponseDto getSpecificCredentialOfferInformation(UUID managementId, UUID offerId) {
        var offer = getCredentialOfferWithExpirationCheck(offerId);
        if (!offer.getCredentialManagement().getId().equals(managementId)) {
            throw new ResourceNotFoundException("No offer with offerId %s found".formatted(offerId));
        }

        return toCredentialInfoResponseDto(offer, applicationProperties);
    }

    /**
     * Update the status of a credential offer.
     *
     * <p>
     * Loads the credential with a pessimistic write lock, converts the incoming
     * {@code requestedNewStatus} DTO to the internal
     * {@link CredentialOfferStatusType},
     * performs the status transition and returns a DTO with the updated state.
     * </p>
     *
     * <p>
     * In this request, a webhook is also triggered. Through this webhook, the state
     * of the Offer or the
     * Management Offer is sent back to the Business Issuer. This depends on the
     * current state of the Offer.
     * If the Management Offer is in a pre-issuance state (INIT), the webhook is
     * first triggered with the status
     * change of the Offer (in this case, there can only be one).
     * Afterwards, during the post-issuance process, a possible status change of the
     * Management Offer is processed.
     * If the status changes, the Management Offer status transition is then sent
     * via webhook.
     * </p>
     *
     * <p>
     * Changed status lists are only saved (and marked as pending publication) in
     * this transaction; they are listed in the returned DTO and must be published
     * after the commit, see {@link CredentialStatusUpdateService}.
     * </p>
     *
     * @param credentialManagementId the id of the credential offer to update
     * @param requestedNewStatus     the requested new status DTO
     * @return an {@link UpdateStatusResponseDto} describing the updated credential
     * status
     * @throws ResourceNotFoundException if no credential offer with the given id
     *                                   exists
     * @throws BadRequestException       if the requested transition is invalid or
     *                                   cannot be performed
     */
    @Transactional
    public UpdateStatusResponseDto updateCredentialStatus(
            @NotNull UUID credentialManagementId,
            @NotNull UpdateCredentialStatusRequestTypeDto requestedNewStatus) {

        var mgmt = getCredentialManagementWithExpirationCheck(credentialManagementId);

        var managementEvent = toCredentialManagementEvent(requestedNewStatus);
        var offerEvent = toCredentialOfferEvent(requestedNewStatus);

        validateIssuanceNotSkipped(managementEvent, mgmt);

        validateSubjectDataSet(mgmt, requestedNewStatus);

        validateReadyOnlyInInit(offerEvent, mgmt);


        return stateService.handleStatusChange(
                mgmt, managementEvent, offerEvent);
    }

    /**
     * Retrieve the current status of a credential offer.
     *
     * <p>
     * Loads the credential and returns a mapped {@link StatusResponseDto}. This
     * method is
     * transactional and not read-only because loading the credential may update its
     * state when
     * the offer has expired.
     * </p>
     *
     * @param credentialManagementId the id of the credential offer
     * @return the {@link StatusResponseDto} representing the credential's current
     * status
     * @throws ResourceNotFoundException if no credential with the given id exists
     */
    @Transactional
    public StatusResponseDto getCredentialStatus(UUID credentialManagementId) {
        CredentialManagement credentialManagement = getCredentialManagementWithExpirationCheck(credentialManagementId);

        if (credentialManagement.isPreIssuanceProcess()) {
            var credentialOffer = credentialManagement.getCredentialOffers()
                    .stream()
                    .findFirst()
                    .orElseThrow(() -> new ResourceNotFoundException(
                            "No credential offer found for management id %s".formatted(credentialManagementId)));

            return toStatusResponseDto(credentialOffer);
        }

        return toStatusResponseDto(credentialManagement);
    }

    /**
     * Retrieve the current status of a specific credential offer.
     *
     * <p>
     * Loads the credential and returns a mapped {@link StatusResponseDto}. This
     * method is
     * transactional and not read-only because loading the credential may update its
     * state when
     * the offer has expired.
     * </p>
     *
     * @param credentialManagementId the id of the credential offer
     * @param offerId                the id of the offer
     * @return the {@link StatusResponseDto} representing the credential's current
     * status
     * @throws ResourceNotFoundException if no credential with the given id exists
     */
    @Transactional
    public StatusResponseDto getCredentialOfferStatus(UUID credentialManagementId, UUID offerId) {
        CredentialOffer offer = getCredentialOfferWithExpirationCheck(offerId);
        if (!offer.getCredentialManagement().getId().equals(credentialManagementId)) {
            throw new ResourceNotFoundException("No offer with offerId %s found".formatted(offerId));
        }

        return toStatusResponseDto(offer);
    }

    /**
     * Create a credential offer and return its deeplink.
     *
     * <p>
     * Validates the provided request, determines the issuance batch size from
     * the issuer metadata, creates and persists a new credential offer and then
     * builds the deeplink representation for the created offer.
     * </p>
     *
     * @param request the create credential offer request
     * @return a {@link CredentialWithDeeplinkResponseDto} containing the created
     * credential offer and its deeplink
     * @throws BadRequestException   if the request is invalid or referenced
     *                               resources cannot be resolved
     * @throws IllegalStateException if the credential configuration format is
     *                               unsupported
     */
    @Transactional
    public CredentialWithDeeplinkResponseDto createCredentialOfferAndGetDeeplink(
            @Valid CreateCredentialOfferRequestDto request) {

        var isDeferred = request.getCredentialMetadata() != null && Boolean.TRUE.equals(request.getCredentialMetadata().deferred());
        var offerData = readOfferData(request.getCredentialSubjectData(), isDeferred);
        validationService.validateCredentialOfferCreateRequest(request, offerData);

        var credentialMgmt = createCredentialOffer(request, offerData);
        var credentialOffer = credentialMgmt.getCredentialOffers().stream()
                .findFirst()
                .orElseThrow(() -> new IllegalStateException("No credential offer created"));

        return CredentialOfferMapper.toCredentialWithDeeplinkResponseDto(
                applicationProperties, credentialMgmt, credentialOffer);
    }

    /**
     * Creates an initial credential offer for renewal purposes.
     *
     * @param credentialManagement the credential management
     * @return the created credential offer
     */
    public CredentialOffer createInitialCredentialOfferForRenewal(CredentialManagement credentialManagement) {
        var offer = persistenceService.saveCredentialOffer(
                CredentialOffer.builder()
                        .credentialManagement(credentialManagement)
                        .credentialStatus(CredentialOfferStatusType.REQUESTED)
                        .build());

        credentialManagement.addCredentialOffer(offer);
        credentialManagement.setRenewalRequestCnt(credentialManagement.getRenewalRequestCnt() + 1);

        persistenceService.saveCredentialManagement(credentialManagement);

        return offer;
    }

    /**
     * Updates an existing {@link CredentialOffer} using data from a renewal
     * response.
     *
     * <p>
     * Constructs a temporary {@link CreateCredentialOfferRequestDto} from the
     * provided
     * {@code request}, validates the constructed request against issuer metadata
     * and claim
     * constraints, resolves the referenced status lists, applies the refreshed data
     * to
     * {@code existingOffer}, persists the updated offer and registers its status
     * list indexes.
     * </p>
     *
     * @param request       the renewal response containing new offer data (must be
     *                      valid)
     * @param existingOffer the persisted credential offer to update
     * @return the persisted {@link CredentialOffer} after applying the renewal data
     * @throws BadRequestException   if validation fails or referenced status lists
     *                               cannot be resolved
     * @throws IllegalStateException if the credential configuration format is
     *                               unsupported
     */
    public CredentialOffer updateOfferFromRenewalResponse(@Valid RenewalResponseDto request,
                                                          CredentialOffer existingOffer) {

        CreateCredentialOfferRequestDto newOffer = CredentialOfferMapper.toOfferFromRenewal(request);
        var offerData = readOfferData(newOffer.getCredentialSubjectData(), false);

        validationService.validateCredentialOfferCreateRequest(newOffer, offerData);

        var statusLists = statusListOrchestrator.lockAndValidateStatusListsForOffer(newOffer);

        // Validate issuer DIDs match
        var issuerDid = validationService.determineIssuerDid(newOffer, applicationProperties.getIssuerId());
        validationService.ensureMatchingIssuerDids(issuerDid, applicationProperties.getIssuerId(), statusLists);

        CredentialOfferMapper.updateOfferFromDto(existingOffer, newOffer, offerData);

        CredentialOffer entity = persistenceService.saveCredentialOffer(existingOffer);

        persistenceService.saveStatusListEntries(
                statusLists,
                entity.getId(),
                issuerMetadata.getIssuanceBatchSize());

        return entity;
    }

    /**
     * Updates the deferred offer of the given management under a write lock. Optionally
     * <ul>
     *     <li>validates and applies new credential subject data</li>
     *     <li>updates / applies credential validity bounds</li>
     *     <li>marks the deferred offer ready</li>
     * </ul>
     *
     * @param credentialManagementId the management whose deferred offer is updated
     * @param update                 new subject data (plain or JWT), ready flag, credential validity
     * @return the offer id and its resulting status
     * @throws ResourceNotFoundException if the management does not exist
     * @throws BadRequestException       if no offer is {@code DEFERRED}, the data is invalid, or the
     *                                   offer is set ready without any data
     */
    @Transactional
    public UpdateStatusResponseDto updateOfferData(@NotNull UUID credentialManagementId, @Valid UpdateCredentialOfferRequestDto update) {
        CredentialOffer offer = loadCredentialOfferForUpdate(credentialManagementId);
        Map<String, Object> offerData = loadOfferDataUpdate(offer, update);

        if (CollectionUtils.isEmpty(offerData) && CollectionUtils.isEmpty(offer.getOfferData()) && update.isReady()) {
            throw new BadRequestException("Credential Offer can only be set ready if data has been provided");
        }
        if (update.isReady()) {
            stateService.markOfferAsReady(offer);
        }
        if (!CollectionUtils.isEmpty(offerData)) {
            offer.setOfferData(offerData);
        }
        if (update.getCredentialValidFrom() != null) {
            offer.setCredentialValidFrom(update.getCredentialValidFrom());
        }
        if (update.getCredentialValidUntil() != null) {
            offer.setCredentialValidUntil(update.getCredentialValidUntil());
        }
        // Revalidate Date Span
        validationService.validateOfferedCredentialValiditySpan(offer.getCredentialValidUntil(), offer.getCredentialValidFrom());

        persistenceService.saveCredentialOffer(offer);

        return toUpdateStatusResponseDto(offer);
    }

    /**
     * Update the offer data for a deferred credential.
     *
     * <p>
     * Loads the credential offer with a pessimistic write lock and verifies that
     * the
     * offer is a deferred offer currently in the {@code DEFERRED} state. If the
     * check
     * fails a {@link BadRequestException} is thrown. Further processing (validation
     * and
     * persisting the updated offer data) continues after this method's initial
     * checks.
     * </p>
     *
     * @param credentialManagementId the id of the credential management offer to
     *                               update
     * @param unparsedOfferData      the credential subject data to apply to the
     *                               deferred offer
     * @return an {@link UpdateStatusResponseDto} describing the updated credential
     * status
     * @throws ResourceNotFoundException if no credential offer with the given id
     *                                   exists
     * @throws BadRequestException       if the credential is not deferred or has an
     *                                   incorrect status
     */
    @Transactional
    public UpdateStatusResponseDto updateOfferDataForDeferred(@NotNull UUID credentialManagementId,
                                                              Object unparsedOfferData) {
        var storedCredentialOffer = loadCredentialOfferForUpdate(credentialManagementId);
        Object rawOfferData = parseOfferData(unparsedOfferData);

        // check if offerData matches the expected metadata claims
        var offerData = readOfferData(rawOfferData, false);
        validateNewOfferData(storedCredentialOffer, offerData);

        // update the offer data
        stateService.markOfferAsReady(storedCredentialOffer);
        storedCredentialOffer.setOfferData(offerData);
        persistenceService.saveCredentialOffer(storedCredentialOffer);

        return toUpdateStatusResponseDto(storedCredentialOffer);
    }

    private void validateNewOfferData(CredentialOffer storedCredentialOffer, Map<String, Object> offerData) {
        var credentialOfferMetadata = storedCredentialOffer.getMetadataCredentialSupportedId().getFirst();
        var credentialConfig = issuerMetadata.getCredentialConfigurationById(credentialOfferMetadata);

        validationService.validateCredentialRequestOfferData(offerData, true, credentialConfig);
    }

    private Map<String, Object> loadOfferDataUpdate(CredentialOffer offer, UpdateCredentialOfferRequestDto update) {
        Map<String, Object> offerData = null;
        if (update.getCredentialSubjectDataJwt() != null) {
            offerData = CredentialOffer.readOfferDataJWTDataIntegrityProtected(update.getCredentialSubjectDataJwt());
        } else if (update.getCredentialSubjectData() != null) {
            offerData = CredentialOffer.readOfferDataMap(update.getCredentialSubjectData());
        }
        if (offerData != null) {
            validateNewOfferData(offer, offerData);
        }
        return offerData;
    }

    private @NonNull CredentialOffer loadCredentialOfferForUpdate(UUID credentialManagementId) {
        var mgmt = getCredentialManagementWithExpirationCheck(credentialManagementId);
        var storedCredentialOffer = mgmt.getCredentialOffers().stream()
                .filter(CredentialOffer::isDeferredOffer)
                .findFirst()
                .orElseThrow(() -> new BadRequestException(
                        "Credential is either not deferred or has an incorrect status, cannot update offer data"));

        if (!storedCredentialOffer.isDeferredOffer()
                || storedCredentialOffer.getCredentialStatus() != CredentialOfferStatusType.DEFERRED) {
            throw new BadRequestException(
                    "Credential is either not deferred or has an incorrect status, cannot update offer data");
        }
        return storedCredentialOffer;
    }

    /**
     * @param unparsedOfferData The offer data, potentially a JSON String or JWT String
     * @return the offerdata as String or as Map
     */
    private Object parseOfferData(Object unparsedOfferData) {
        if (!(unparsedOfferData instanceof String)) {
            // Already parsed or cannot be further parsed here
            return unparsedOfferData;
        }
        String unparsedOfferDataString = unparsedOfferData.toString();
        // The offer data is a json map
        if (unparsedOfferDataString.startsWith("{")) {
            try {
                return objectMapper.readValue(unparsedOfferDataString, new TypeReference<Map<String, Object>>() {
                });
            } catch (JacksonException e) {
                throw new BadRequestException("Offer Data %s cannot be parsed".formatted(unparsedOfferDataString), e);
            }
        }
        return unparsedOfferDataString;
    }

    /**
     * Retrieve the {@link ConfigurationOverride} for a credential offer identified
     * by the given tenant id.
     *
     * @param tenantId the tenant id associated with the credential offer
     * @return the {@link ConfigurationOverride} of the found credential offer, or
     * {@code null} if no override is set
     * @throws ResourceNotFoundException if no credential offer exists for the
     *                                   provided tenant id
     * @throws ResourceGoneException     if the credential has been revoked, the offer has expired or was cancelled
     */
    @Transactional
    public ConfigurationOverride getConfigurationOverrideByTenantId(UUID tenantId) {
        var offer = getCredentialOfferByTenantId(tenantId);
        return offer.getConfigurationOverride();
    }

    /**
     * Retrieve the credential offer of a tenant identified by the tenant id.
     *
     * <p>Once the latest offer of the tenant has been canceled or has expired, no credential was issued for it
     * and the tenant specific metadata is no longer available. An issued offer is still returned
     * because the credential issued for it references that metadata.</p>
     *
     * @param tenantId the tenant id associated with the credential offer
     * @return the latest {@link CredentialOffer} of the tenant
     * @throws ResourceNotFoundException if no credential offer exists for the provided tenant id
     * @throws ResourceGoneException     if the credential offer of the tenant is canceled or expired
     */
    @Transactional
    public CredentialOffer getCredentialOfferByTenantId(UUID tenantId) {
        var offer = persistenceService.findCredentialOfferByMetadataTenantId(tenantId);

        if (CredentialStatusManagementType.REVOKED.equals(offer.getCredentialManagement().getCredentialManagementStatus())
                || CredentialOfferStatusType.getUnissuedTerminalStates().contains(offer.getCredentialStatus())) {
            throw new ResourceGoneException(
                    "Credential offer for tenant %s is %s and therefore no longer available"
                            .formatted(tenantId, offer.getCredentialStatus()));
        }

        return offer;
    }

    /**
     * Retrieves credential management with a pessimistic write lock and checks for
     * expiration, expiring the affected offers.
     *
     * <p>Takes the lock unconditionally because expiration handling can itself mutate
     * and persist the aggregate (see
     * {@link CredentialOfferExpirationService#expireCredentialOfferIfExpired(CredentialOffer)}) and every caller
     * of this method eventually does the same. It serializes against a concurrently
     * running renewal, which holds the same row lock (via {@code findByAccessToken}/
     * {@code findByRefreshToken}) for the whole renewal transaction. Without this lock,
     * a caller could read the aggregate before the renewal's new credential offer is
     * committed, decide its own updates from that stale snapshot, and then persist them
     * without ever touching the renewed offer's status-list entry.</p>
     *
     * @param managementId the management ID
     * @return the locked credential management with updated offer states
     */
    private CredentialManagement getCredentialManagementWithExpirationCheck(UUID managementId) {
        return applyExpirationCheck(persistenceService.findCredentialManagementByIdForUpdate(managementId));
    }

    private CredentialManagement applyExpirationCheck(CredentialManagement mgmt) {
        // Make sure only offer is returned if it is not expired
        mgmt.getCredentialOffers().forEach(expirationService::expireCredentialOfferIfExpired);

        return persistenceService.saveCredentialManagement(mgmt);
    }

    private CredentialOffer getCredentialOfferWithExpirationCheck(UUID offerId) {
        var offer = persistenceService.findCredentialOfferByIdForUpdate(offerId);

        return expirationService.expireCredentialOfferIfExpired(offer);
    }

    /**
     * Creates and persists a new credential offer.
     *
     * @param requestDto the credential offer request
     * @param offerData  the parsed offer data
     * @return the created credential management with the offer
     */
    private CredentialManagement createCredentialOffer(
            CreateCredentialOfferRequestDto requestDto,
            Map<String, Object> offerData) {

        long offerDuration = requestDto.getOfferValiditySeconds() > 0
                ? requestDto.getOfferValiditySeconds()
                : applicationProperties.getOfferValidity();

        var expiration = Instant.now().plusSeconds(
                offerDuration);

        // Get used status lists and ensure they are managed by the issuer
        var statusLists = statusListOrchestrator.lockAndValidateStatusListsForOffer(requestDto);

        // Validate issuer DIDs match
        var issuerDid = validationService.determineIssuerDid(requestDto, applicationProperties.getIssuerId());
        validationService.ensureMatchingIssuerDids(issuerDid, applicationProperties.getIssuerId(), statusLists);

        CredentialManagement credentialManagement = persistenceService.saveCredentialManagement(
                CredentialManagement.builder()
                        .id(UUID.randomUUID())
                        .accessToken(UUID.randomUUID())
                        .credentialManagementStatus(CredentialStatusManagementType.INIT)
                        .renewalResponseCnt(0)
                        .renewalRequestCnt(0)
                        .metadataTenantId(applicationProperties.isSignedMetadataEnabled() ? UUID.randomUUID() : null)
                        .build());
        var builder = CredentialOffer.builder()
                .credentialStatus(CredentialOfferStatusType.OFFERED)
                .metadataCredentialSupportedId(requestDto.getMetadataCredentialSupportedId())
                .preAuthorizedCode(UUID.randomUUID())
                .offerData(offerData)
                .offerExpirationTimestamp(expiration.getEpochSecond())
                .credentialValidFrom(requestDto.getCredentialValidFrom())
                .deferredOfferValiditySeconds(requestDto.getDeferredOfferValiditySeconds())
                .credentialValidUntil(requestDto.getCredentialValidUntil())
                .credentialMetadata(toCredentialOfferMetadata(requestDto.getCredentialMetadata()))
                .configurationOverride(toConfigurationOverride(requestDto.getConfigurationOverride()))
                .credentialManagement(credentialManagement);
        Optional.ofNullable(requestDto.getTransactionCodeConfig()).ifPresent(txConf -> {
            if (txConf.isUseTransactionCode()) {
                var inputMode = Optional.ofNullable(txConf.getInputMode())
                        .orElse(TransactionCodeConfigDto.INPUT_MODE_NUMERIC);
                builder.txCode(createPin(txConf.getLength(), inputMode));
                builder.txCodeRetries(0);
                builder.txCodeDescription(txConf.getDescription());
                builder.txCodeInputMode(inputMode);
            }
        });
        CredentialOffer entity = persistenceService.saveCredentialOffer(builder.build());

        credentialManagement.addCredentialOffer(entity);
        var newCredentialManagement = persistenceService.saveCredentialManagement(credentialManagement);

        log.debug("Created Credential offer {} valid until {}", entity.getId(), expiration.toEpochMilli());

        var statusListEntries = issuerMetadata.isBatchIssuanceAllowed() ? issuerMetadata.getIssuanceBatchSize() : 1;

        persistenceService.saveStatusListEntries(
                statusLists,
                entity.getId(),
                statusListEntries);

        return newCredentialManagement;
    }

    private static final String ALPHANUMERIC_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

    /**
     * Creates a random pin/tx code with the specified length.
     *
     * @param length    the number of characters for the generated pin to have.
     * @param inputMode the input mode; {@link TransactionCodeConfigDto#INPUT_MODE_TEXT} yields alphanumeric
     *                  text, otherwise a numeric pin is generated.
     * @return a pin of the specified length matching the input mode
     */
    private String createPin(int length, String inputMode) {
        if (TransactionCodeConfigDto.INPUT_MODE_TEXT.equals(inputMode)) {
            StringBuilder pin = new StringBuilder(length);
            for (int i = 0; i < length; i++) {
                pin.append(ALPHANUMERIC_CHARS.charAt(secureRandom.nextInt(ALPHANUMERIC_CHARS.length())));
            }
            return pin.toString();
        }
        long upperBound = Math.powExact(10L, length);
        // Add padding in front
        String format = "%0" + Integer.toString(length) + "d";
        return String.format(format, secureRandom.nextLong(upperBound));
    }
}