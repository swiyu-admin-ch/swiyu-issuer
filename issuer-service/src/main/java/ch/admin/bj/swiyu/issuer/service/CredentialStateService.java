package ch.admin.bj.swiyu.issuer.service;

import ch.admin.bj.swiyu.issuer.domain.credentialoffer.CredentialManagement;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.CredentialOffer;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.CredentialStateMachine;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.statemachine.CredentialStateMachineConfig;
import ch.admin.bj.swiyu.issuer.dto.credentialofferstatus.UpdateStatusResponseDto;
import ch.admin.bj.swiyu.issuer.service.management.CredentialManagementMapper;
import ch.admin.bj.swiyu.issuer.service.persistence.CredentialPersistenceService;
import ch.admin.bj.swiyu.issuer.service.statuslist.StatusListPersistenceService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

/**
 * Service responsible for managing credential state transitions and publishing state change events.
 *
 * <p>This service encapsulates all state machine orchestration and event publishing logic,
 * separating it from the main business logic of credential management.</p>
 */
@Service
@Slf4j
@RequiredArgsConstructor
public class CredentialStateService {

    private final CredentialStateMachine credentialStateMachine;
    private final CredentialPersistenceService persistenceService;
    private final StatusListPersistenceService statusListPersistenceService;


    /**
     * Updates the offer state to EXPIRED and persists it.
     * The state change event is published by the {@code EXPIRE} transition action.
     *
     * @param credentialOffer the credential offer to expire
     * @return the persisted, expired offer
     */
    public CredentialOffer expireOfferAndPublish(CredentialOffer credentialOffer) {
        credentialStateMachine.sendEventAndUpdateStatus(
                credentialOffer,
                CredentialStateMachineConfig.CredentialOfferEvent.EXPIRE);

        return persistenceService.saveCredentialOffer(credentialOffer);
    }

    /**
     * Updates the offer state to READY.
     *
     * @param credentialOffer the credential offer to mark as ready
     */
    public void markOfferAsReady(CredentialOffer credentialOffer) {
        credentialStateMachine.sendEventAndUpdateStatus(
                credentialOffer,
                CredentialStateMachineConfig.CredentialOfferEvent.READY);
    }

    /**
     * Handle status changes for post-issuance process.
     * In post-issuance, the CredentialManagement status is leading.
     *
     * <p>The returned DTO lists the status lists whose content was changed by the transition. They are only changed in
     * the database; the caller has to publish them to the status registry after the transaction has been
     * committed.</p>
     */
    public UpdateStatusResponseDto handleStatusChange(
            CredentialManagement mgmt,
            CredentialStateMachineConfig.CredentialManagementEvent managementEvent,
            CredentialStateMachineConfig.CredentialOfferEvent offerEvent) {

        // Update states using state service. If event is null, state machine will not perform a transition.
        var managementResult = credentialStateMachine.sendEventAndUpdateStatus(mgmt, managementEvent);
        mgmt.getCredentialOffers().forEach(o -> credentialStateMachine.sendEventAndUpdateStatus(o, offerEvent));
        return CredentialManagementMapper.toUpdateStatusResponseDto(mgmt, managementResult.changedStatusListIds());
    }
}
