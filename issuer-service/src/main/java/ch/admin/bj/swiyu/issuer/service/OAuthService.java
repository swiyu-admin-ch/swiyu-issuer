package ch.admin.bj.swiyu.issuer.service;

import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.CollectionUtils;

import ch.admin.bj.swiyu.issuer.common.config.ApplicationProperties;
import ch.admin.bj.swiyu.issuer.common.exception.CredentialOfferNotProcessableOAuthException;
import ch.admin.bj.swiyu.issuer.common.exception.InvalidTxCodeException;
import ch.admin.bj.swiyu.issuer.common.exception.OAuthException;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.CredentialManagement;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.CredentialManagementRepository;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.CredentialOffer;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.CredentialOfferRepository;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.CredentialOfferStatusType;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.CredentialStateMachine;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.CredentialStatusManagementType;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.statemachine.CredentialStateMachineConfig;
import ch.admin.bj.swiyu.issuer.dto.oid4vci.OAuthTokenDto;
import ch.admin.bj.swiyu.issuer.dto.oid4vci.OAuthTokenTypeDto;
import ch.admin.bj.swiyu.issuer.service.webhook.EventProducerService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;

/**
 * Service for performing OAuth 2.0 Authorization Server related tasks
 */
@Slf4j
@RequiredArgsConstructor
@Service
public class OAuthService {
    private final ApplicationProperties applicationProperties;
    private final EventProducerService eventProducerService;
    private final CredentialOfferRepository credentialOfferRepository;
    private final CredentialManagementRepository credentialManagementRepository;
    private final CredentialStateMachine credentialStateMachine;
    private final CredentialOfferExpirationService credentialOfferExpirationService;

    /**
     * Issues an OAuth token for a given pre-authorization code created by issuer
     * mgmt
     *
     * @param offer Credential Offer for which the OAuth token will be issued
     * @return OAuth authorization token which can be used in credential service
     * endpoint
     * @throws OAuthException if no offer was found with associated pre-auth_code
     */
    @Transactional(propagation = Propagation.MANDATORY)
    public OAuthTokenDto issueOAuthToken(CredentialOffer offer) {
        var mgmt = offer.getCredentialManagement();
        log.info(
                "Pre-Authorized code consumed, sending Access Token {}. Management ID is {}, offer ID is {} and new status is {}",
                mgmt.getAccessToken(), mgmt.getId(), offer.getId(), offer.getCredentialStatus());
        credentialStateMachine.sendEventAndUpdateStatus(offer, CredentialStateMachineConfig.CredentialOfferEvent.CLAIM);
        return updateOAuthTokens(mgmt);
    }

    /**
     * Retrieves and validates the Credential Offer using data as provided by a request to the Token Endpoint
     *
     * @param preAuthCode the pre-authorized_code used once to load the credential offer
     * @param txCode      optional transaction code as second factor
     * @return the credential offer object associated with the provided preAuthCode
     * @throws OAuthException         when the provided preAuth code was incorrect, already used or too many attempts with incorrect txCode were made
     * @throws InvalidTxCodeException when the provided txCode was incorrect. This indicates that it should be tried again with a different txCode
     */
    @Transactional(propagation = Propagation.MANDATORY, noRollbackFor = {InvalidTxCodeException.class,
            CredentialOfferNotProcessableOAuthException.class})
    public CredentialOffer getCredentialOfferWithTokenRequestData(String preAuthCode, String txCode) {
        CredentialOffer offer = getCredentialOfferByPreAuthCode(preAuthCode);

        if (offer.getCredentialStatus() != CredentialOfferStatusType.OFFERED) {
            log.debug("Refused to issue OAuth token. Credential offer {} has already state {}.", offer.getId(),
                    offer.getCredentialStatus());
            throw new CredentialOfferNotProcessableOAuthException("Credential Offer has already been used");
        }

        if (offer.requiresTransactionCode()) {
            // Count Retries, the total number of attempts is the initial try + retries
            if (offer.getTxCodeRetries() > applicationProperties.getTxCodeRetries()) {
                invalidateCredentialOffer(offer);
                throw InvalidTxCodeException.tooManyInvalidTxCodeException();
            }
            if (!offer.getTxCode().equals(txCode)) {
                offer.incrementTxCodeRetries();
                throw InvalidTxCodeException.invalidTxCode();
            }

        }

        return offer;
    }

    /**
     * Get Credential Management by access token
     *
     * @param accessToken OAuth 2.0 access token
     * @return CredentialManagement associated with the access token
     * @throws OAuthException if no offer was found with associated access_token
     */
    @Transactional(propagation = Propagation.MANDATORY)
    public CredentialManagement getCredentialManagementByAccessToken(String accessToken) {
        var uuid = uuidOrException(accessToken);
        var mgmt = credentialManagementRepository.findByAccessToken(uuid);

        // check expiration
        if (mgmt.isEmpty() || mgmt.get().hasTokenExpirationPassed()) {
            throw OAuthException.invalidToken("Invalid accessToken");
        }

        return mgmt.get();
    }

    /**
     * Use OAuth 2.0 refresh_token to get a fresh access_token and refresh_token
     *
     * @param refreshToken old refresh token
     * @return OAuth2.0 response with access_token and refresh_token
     * @throws OAuthException if no offer was found with associated refresh_token
     */
    @Transactional(propagation = Propagation.MANDATORY)
    public OAuthTokenDto refreshOAuthToken(String refreshToken) {
        var credentialManagement = getUnrevokedCredentialOfferByRefreshToken(refreshToken);
        log.info("Refreshing OAuth 2.0 token for Management ID is {} and associated status is {}",
                credentialManagement.getId(), credentialManagement.getCredentialManagementStatus());
        credentialManagement.setTokenIssuanceTimestamp(applicationProperties.getTokenTTL());
        return updateOAuthTokens(credentialManagement);
    }

    /**
     * Retrieve a non-revoked CredentialManagement by its refresh token.
     * <p>
     * Validates that the provided refresh token is a UUID, looks up the
     * corresponding CredentialManagement and ensures it is not in the
     * \`REVOKED\` state.
     *
     * @param refreshToken the refresh token string (expected UUID)
     * @return the matching non-revoked CredentialManagement
     * @throws OAuthException if the token is not a valid UUID or no non-revoked
     *                        credential is found
     */
    @Transactional
    public CredentialManagement getUnrevokedCredentialOfferByRefreshToken(String refreshToken) {
        var uuid = uuidOrException(refreshToken);
        return getNonRevokedCredentialOffer(credentialManagementRepository.findByRefreshToken(uuid))
                .orElseThrow(() -> OAuthException.invalidToken("Invalid refresh token"));
    }

    /**
     * Extracts the access token without bearer / dpop prefix from the HTTP
     * Authorization Header string.
     *
     * @param authorizationRequestHeader value of Authorization Header
     * @return access token provided in the authorization header
     * @throws OAuthException if no or incorrect authorization header is found
     */
    public String getAccessToken(String authorizationRequestHeader) {
        if (authorizationRequestHeader == null) {
            throw OAuthException.invalidRequest("No authorization header found");
        }
        var regexPattern = Pattern.compile("(bearer|dpop) (.+)", Pattern.CASE_INSENSITIVE);
        var matcher = regexPattern.matcher(authorizationRequestHeader);
        if (!matcher.find()) {
            throw OAuthException.invalidRequest("No bearer token found");
        }
        return matcher.group(2);
    }

    /**
     * Update the OAuth 2.0 access_token and refresh_token
     *
     * @param mgmt credential offer which is being updated
     * @return OAuthTokenDto with the new access and refresh token
     */
    private OAuthTokenDto updateOAuthTokens(CredentialManagement mgmt) {
        mgmt.setTokenIssuanceTimestamp(applicationProperties.getTokenTTL());
        UUID newAccessToken = UUID.randomUUID();
        mgmt.setAccessToken(newAccessToken);

        OAuthTokenDto.OAuthTokenDtoBuilder oauthTokenResponseBuilder = OAuthTokenDto.builder()
                .accessToken(newAccessToken.toString())
                .expiresIn(applicationProperties.getTokenTTL());


        if (applicationProperties.isAllowTokenRefresh()) {
            if (mgmt.getRefreshToken() == null || applicationProperties.isAllowRefreshTokenRotation()) {
                var newRefreshToken = UUID.randomUUID();
                mgmt.setRefreshToken(newRefreshToken);
                oauthTokenResponseBuilder.refreshToken(newRefreshToken.toString());
            } else {
                oauthTokenResponseBuilder.refreshToken(mgmt.getRefreshToken().toString());
            }
        }

        if (CollectionUtils.isEmpty(mgmt.getDpopKey())) {
            // If we have a DPoP Key registered we use DPoP tokens
            oauthTokenResponseBuilder.tokenType(OAuthTokenTypeDto.BEARER);
        } else {
            oauthTokenResponseBuilder.tokenType(OAuthTokenTypeDto.DPoP);
        }

        credentialManagementRepository.save(mgmt);
        return oauthTokenResponseBuilder.build();
    }

    private CredentialOffer getCredentialOfferByPreAuthCode(String preAuthCode) {
        var uuid = uuidOrException(preAuthCode);
        var credentialOffer = credentialOfferRepository.findByPreAuthorizedCode(uuid);
        return getExpirationCheckedCredentialOffer(credentialOffer)
                .orElseThrow(() -> OAuthException.invalidGrant("Invalid preAuthCode"));
    }

    private void invalidateCredentialOffer(CredentialOffer offer) {
        credentialStateMachine.sendEventAndUpdateStatus(offer,
                CredentialStateMachineConfig.CredentialOfferEvent.CANCEL);
        credentialOfferRepository.save(offer);
    }

    private Optional<CredentialManagement> getNonRevokedCredentialOffer(
            Optional<CredentialManagement> credentialOffer) {
        return credentialOffer
                .filter(offer -> offer.getCredentialManagementStatus() != CredentialStatusManagementType.REVOKED);
    }

    private Optional<CredentialOffer> getExpirationCheckedCredentialOffer(Optional<CredentialOffer> credentialOffer) {
        return credentialOffer.map(credentialOfferExpirationService::expireCredentialOfferIfExpired);
    }

    /**
     * parses the UUID of a preAuthCode
     *
     * @param preAuthCode token
     * @return uuid of the preAuthCode
     * @throws OAuthException (Invalid Request)
     */
    private UUID uuidOrException(String preAuthCode) {
        try {
            return UUID.fromString(preAuthCode);
        } catch (IllegalArgumentException ex) {
            throw OAuthException.invalidRequest("Expecting a correct UUID");
        }
    }
}