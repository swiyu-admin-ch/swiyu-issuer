package ch.admin.bj.swiyu.issuer.service.credential;

import ch.admin.bj.swiyu.issuer.common.exception.CredentialOfferNotProcessableException;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.ClientAgentInfo;
import ch.admin.bj.swiyu.issuer.dto.oid4vci.CredentialEnvelopeDto;
import ch.admin.bj.swiyu.issuer.dto.oid4vci.DeferredCredentialEndpointRequestDto;
import ch.admin.bj.swiyu.issuer.dto.oid4vci.issuance.CreateCredentialRequestDto;
import lombok.AllArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Facade delegating credential-related operations to specialized services.
 */
@Service
@AllArgsConstructor
public class CredentialServiceOrchestrator {

    private final CredentialIssuanceService credentialIssuanceService;
    private final DeferredCredentialService deferredCredentialService;

    /**
     * Issues a credential (OID4VCI 2.0).
     */
    @Transactional
    public CredentialEnvelopeDto createCredential(CreateCredentialRequestDto credentialRequestDto,
                                                  String accessToken,
                                                  ClientAgentInfo clientInfo,
                                                  String dpopKey) {
        return credentialIssuanceService.createCredential(credentialRequestDto, accessToken, clientInfo, dpopKey);
    }

    /**
     * Issues a deferred credential (OID4VCI 2.0).
     *
     * <p>Does not roll back on {@link CredentialOfferNotProcessableException} so that an offer which is detected as
     * expired while resolving the request stays marked as expired instead of being left for the expiration
     * scheduler.</p>
     */
    @Transactional(noRollbackFor = CredentialOfferNotProcessableException.class)
    public CredentialEnvelopeDto createCredentialFromDeferredRequest(
            DeferredCredentialEndpointRequestDto deferredCredentialRequest,
            String accessToken) {
        return deferredCredentialService.createCredentialFromDeferredRequest(deferredCredentialRequest, accessToken);
    }
}

