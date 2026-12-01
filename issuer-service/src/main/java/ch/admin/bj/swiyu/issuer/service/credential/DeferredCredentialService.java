package ch.admin.bj.swiyu.issuer.service.credential;

import ch.admin.bj.swiyu.issuer.domain.credentialoffer.statemachine.CredentialStateMachineConfig;
import ch.admin.bj.swiyu.issuer.dto.oid4vci.CredentialEnvelopeDto;
import ch.admin.bj.swiyu.issuer.dto.oid4vci.DeferredCredentialEndpointRequestDto;
import ch.admin.bj.swiyu.issuer.common.exception.OAuthException;
import ch.admin.bj.swiyu.issuer.common.exception.Oid4vcException;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.*;
import ch.admin.bj.swiyu.issuer.domain.openid.credentialrequest.CredentialResponseEncryptionClass;
import ch.admin.bj.swiyu.issuer.service.CredentialBuilder;
import ch.admin.bj.swiyu.issuer.service.CredentialOfferExpirationService;
import ch.admin.bj.swiyu.issuer.service.offer.CredentialFormatFactory;
import ch.admin.bj.swiyu.issuer.service.enc.JweService;
import ch.admin.bj.swiyu.issuer.service.OAuthService;
import ch.admin.bj.swiyu.issuer.service.webhook.EventProducerService;
import lombok.AllArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static ch.admin.bj.swiyu.issuer.common.exception.CredentialRequestError.*;
import static ch.admin.bj.swiyu.issuer.domain.credentialoffer.statemachine.CredentialStateMachineConfig.CredentialManagementEvent.ISSUE;

/**
 * Handles deferred credential issuance flows.
 */
@Slf4j
@Service
@AllArgsConstructor
public class DeferredCredentialService {

    private final CredentialOfferRepository credentialOfferRepository;
    private final CredentialManagementRepository credentialManagementRepository;
    private final CredentialFormatFactory credentialFormatFactory;
    private final JweService jweService;
    private final OAuthService oAuthService;
    private final EventProducerService eventProducerService;
    private final CredentialStateMachine credentialStateMachine;
    private final CredentialOfferExpirationService credentialOfferExpirationService;

    /**
     * Issues a deferred credential using the OID4VCI 2.0 flow.
     * An expired offer is rejected, but expired beforehand so that the expiry outlives the rejected request.
     *
     * @param deferredCredentialRequest request payload containing transaction and credential parameters
     * @param accessToken               access token authorizing issuance for the transaction
     * @return envelope with the issued credential response
     * @throws Oid4vcException when validation fails (expired, cancelled, or not ready)
     * @throws OAuthException  when the provided access token is invalid or expired
     */
    public CredentialEnvelopeDto createCredentialFromDeferredRequest(
            DeferredCredentialEndpointRequestDto deferredCredentialRequest,
            String accessToken) {

        CredentialOffer credentialOffer = getAndValidateCredentialOfferForDeferred(deferredCredentialRequest,
                accessToken);

        CredentialManagement credentialMgmt = credentialOffer.getCredentialManagement();
        var responseEncryption = Optional.ofNullable(deferredCredentialRequest.credentialResponseEncryption())
                .map(CredentialRequestMapper::toCredentialResponseEncryption)
                .orElse(credentialOffer.getCredentialRequest().getCredentialResponseEncryption());
        var credentialEnvelopeDto = buildEnvelope(credentialOffer, responseEncryption);

        // Only mark issuance completed if the offer is READY (do nothing if still in DEFERRED)
        if (credentialOffer.isOfferReady()) {
            markIssuanceCompleted(credentialOffer, credentialMgmt);
        }

        return credentialEnvelopeDto;
    }


    /**
     * Builds a credential envelope for OID4VCI 2.0 requests.
     * If transaction_id is missing, will generate a new one
     */
    CredentialEnvelopeDto buildEnvelope(CredentialOffer credentialOffer, CredentialResponseEncryptionClass responseEncryption) {
        var credentialSupportedId = getMetadataCredentialSupportedId(credentialOffer);
        CredentialBuilder credentialBuilder = credentialFormatFactory
                .getFormatBuilder(credentialSupportedId)
                .credentialOffer(credentialOffer)
                .credentialResponseEncryption(
                        jweService.issuerMetadataWithEncryptionOptions().getResponseEncryption(),
                        responseEncryption)
                .holderBindings(credentialOffer.getHolderJWKs())
                .credentialType(credentialOffer.getMetadataCredentialSupportedId());
        // Depending on the offer status, build either a ready credential or a deferred one
        if (credentialOffer.isOfferReady()) {
            return credentialBuilder
                    .buildCredentialEnvelope();
        } else {
            var transactionId = credentialOffer.getOrGenerateTransactionId();
            return credentialBuilder
                    .buildDeferredCredential(transactionId);
        }
    }

    /**
     * Extracts and validates the first metadata_credential_supported_id entry.
     *
     * @throws Oid4vcException when missing or empty
     */
    String getMetadataCredentialSupportedId(CredentialOffer credentialOffer) {
        var metadataIds = credentialOffer.getMetadataCredentialSupportedId();
        if (metadataIds == null || metadataIds.isEmpty()) {
            throw new Oid4vcException(CREDENTIAL_REQUEST_DENIED,
                    "Missing metadata_credential_supported_id for deferred issuance",
                    Map.of("offerId", credentialOffer.getId()));
        }
        return metadataIds.getFirst();
    }

    /**
     * Advances state, persists entities, and emits offer state change events after issuance.
     */
    void markIssuanceCompleted(CredentialOffer credentialOffer, CredentialManagement mgmt) {
        credentialStateMachine.sendEventAndUpdateStatus(credentialOffer, CredentialStateMachineConfig.CredentialOfferEvent.ISSUE);
        credentialStateMachine.sendEventAndUpdateStatus(mgmt, ISSUE);

        credentialOfferRepository.save(credentialOffer);
        credentialManagementRepository.save(mgmt);
    }

    /**
     * Resolves the credential offer for a deferred transaction and runs validation checks.
     * An expired offer is expired in its own transaction before it is rejected, so the expiry is committed even
     * though this request fails.
     */
    private CredentialOffer getAndValidateCredentialOfferForDeferred(
            DeferredCredentialEndpointRequestDto deferredCredentialRequest,
            String accessToken) {

        CredentialOffer credentialOffer = getCredentialOfferByTransactionIdAndAccessToken(
                deferredCredentialRequest.transactionId(),
                accessToken);

        if (credentialOfferExpirationService.isExpired(credentialOffer)) {
            // Expire in a separate transaction on purpose: rejecting the request rolls this one back, but the expiry
            // must be committed so the offer does not wait for the expiration scheduler. The loaded instance keeps its
            // old status, hence the status is passed explicitly to the rejection below.
            credentialOfferExpirationService.expireOffer(credentialOffer.getId());
            throw credentialOfferNotProcessable(credentialOffer, CredentialOfferStatusType.EXPIRED);
        }

        validateOfferProcessable(credentialOffer);

        // Only validate presence of credential request when the offer is READY (i.e., not DEFERRED)
        if (credentialOffer.isOfferReady()) {
            validateCredentialRequestPresent(credentialOffer);
        }

        return credentialOffer;
    }

    /**
     * Ensures the offer is still processable (not cancelled/expired).
     */
    void validateOfferProcessable(CredentialOffer credentialOffer) {
        if (!credentialOffer.isProcessableOffer()) {
            throw credentialOfferNotProcessable(credentialOffer, credentialOffer.getCredentialStatus());
        }
    }

    /**
     * Builds the rejection for an offer which can no longer be issued.
     *
     * @param status status of the offer after validation, which may differ from the status it was loaded with
     */
    private Oid4vcException credentialOfferNotProcessable(CredentialOffer credentialOffer,
                                                          CredentialOfferStatusType status) {
        return new Oid4vcException(CREDENTIAL_REQUEST_DENIED,
                "The credential cannot be issued anymore, the offer was either cancelled or expired",
                Map.of(
                        "offerId", credentialOffer.getId(),
                        "transactionId", credentialOffer.getTransactionId(),
                        "status", status
                ));
    }

    /**
     * Ensures the credential request payload exists on the offer.
     */
    void validateCredentialRequestPresent(CredentialOffer credentialOffer) {
        if (credentialOffer.getCredentialRequest() == null) {
            throw new IllegalArgumentException("Credential Request is missing");
        }
    }

    /**
     * Looks up an offer by transaction ID constrained to the provided access token.
     *
     * @throws Oid4vcException when the transaction ID cannot be resolved within the token scope
     */
    private CredentialOffer getCredentialOfferByTransactionIdAndAccessToken(UUID transactionId, String accessToken) {
        CredentialManagement mgmt = oAuthService.getCredentialManagementByAccessToken(accessToken);

        var offers = mgmt.getCredentialOffers();

        return offers.stream().filter(o -> o.getTransactionId() != null
                        && o.getTransactionId().equals(transactionId))
                .findFirst()
                .orElseThrow(() -> new Oid4vcException(INVALID_TRANSACTION_ID,
                        "Invalid transaction id",
                        Map.of("transactionId", transactionId)));
    }
}
