package ch.admin.bj.swiyu.issuer.domain.credentialoffer;

import ch.admin.bj.swiyu.issuer.domain.credentialoffer.statemachine.CredentialStateMachineConfig;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.statemachine.CredentialStateMachineFactory;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.messaging.support.MessageBuilder;
import org.springframework.statemachine.StateMachine;
import org.springframework.statemachine.StateMachineEventResult;
import org.springframework.statemachine.support.DefaultStateMachineContext;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

import java.util.List;
import java.util.UUID;

@Service
@RequiredArgsConstructor
@Slf4j
public class CredentialStateMachine {
    private final CredentialStateMachineFactory stateMachineFactory;


    /**
     * Send event to CredentialManagement state machine and update status.
     *
     * @param credentialManagement The CredentialManagement entity
     * @param event                The event to send
     * @return The result containing the new status and whether the state changed
     */
    public StateTransitionResult<CredentialStatusManagementType> sendEventAndUpdateStatus(
            CredentialManagement credentialManagement,
            CredentialStateMachineConfig.CredentialManagementEvent event) {

        if (event == null) {
            log.info("No transaction requested for {} in state {}", credentialManagement.getId(), credentialManagement.getCredentialManagementStatus());
            return new StateTransitionResult<>(credentialManagement.getCredentialManagementStatus(), false);
        }

        var oldStatus = credentialManagement.getCredentialManagementStatus();

        var managementStateMachine = stateMachineFactory.createManagementStateMachine();
        managementStateMachine.getStateMachineAccessor()
                .doWithAllRegions(access ->
                        access.resetStateMachineReactively(
                                new DefaultStateMachineContext<>(
                                        oldStatus,
                                        null,
                                        null,
                                        null
                                )
                        ).block()
                );

        StateMachineEventResult<CredentialStatusManagementType, CredentialStateMachineConfig.CredentialManagementEvent> stateMachineResult = managementStateMachine
                .sendEvent(
                        Mono.just(
                                MessageBuilder
                                        .withPayload(event)
                                        .setHeader("credentialId", credentialManagement.getId())
                                        .setHeader("oldStatus", oldStatus)
                                        .setHeader(CredentialStateMachineConfig.CREDENTIAL_MANAGEMENT_HEADER, credentialManagement)
                                        .build()
                        )
                )
                .blockLast();

        assert stateMachineResult != null;
        if (stateMachineResult.getResultType().equals(StateMachineEventResult.ResultType.ACCEPTED)) {
            var newStatus = managementStateMachine.getState().getId();
            credentialManagement.setCredentialManagementStatus(newStatus);
            boolean stateChanged = oldStatus != newStatus;
            log.info("Transaction accepted for: {}. New state = {} (changed: {})",
                    stateMachineResult.getMessage(), newStatus, stateChanged);
            return new StateTransitionResult<>(newStatus, stateChanged, changedStatusListIds(managementStateMachine));
        } else {
            log.error("Transaction failed for: {}.", stateMachineResult.getMessage());
            throw new IllegalStateException("Transition failed for " + stateMachineResult.getMessage());
        }
    }

    /**
     * Send event to CredentialOffer state machine and update status.
     *
     * @param credentialOffer The CredentialOffer entity
     * @param event           The event to send
     * @return The result containing the new status and whether the state changed
     */
    public StateTransitionResult<CredentialOfferStatusType> sendEventAndUpdateStatus(
            CredentialOffer credentialOffer,
            CredentialStateMachineConfig.CredentialOfferEvent event) {

        if (event == null) {
            log.info("No transaction requested for {} in state {}", credentialOffer.getId(), credentialOffer.getCredentialStatus());
            return new StateTransitionResult<>(credentialOffer.getCredentialStatus(), false);
        }

        var oldStatus = credentialOffer.getCredentialStatus();

        var offerStateMachine = stateMachineFactory.createOfferStateMachine();
        offerStateMachine.getStateMachineAccessor()
                .doWithAllRegions(access ->
                        access.resetStateMachineReactively(
                                new DefaultStateMachineContext<>(
                                        oldStatus,
                                        null,
                                        null,
                                        null
                                )
                        ).block()
                );

        StateMachineEventResult<CredentialOfferStatusType, CredentialStateMachineConfig.CredentialOfferEvent> stateMachineResult = offerStateMachine
                .sendEvent(
                        Mono.just(
                                MessageBuilder
                                        .withPayload(event)
                                        .setHeader("credentialId", credentialOffer.getId())
                                        .setHeader("oldStatus", oldStatus)
                                        .setHeader(CredentialStateMachineConfig.CREDENTIAL_OFFER_HEADER, credentialOffer)
                                        .build()
                        )
                )
                .blockLast();

        assert stateMachineResult != null;
        if (stateMachineResult.getResultType().equals(StateMachineEventResult.ResultType.ACCEPTED)) {
            var newStatus = offerStateMachine.getState().getId();
            credentialOffer.setCredentialOfferStatus(newStatus);
            boolean stateChanged = oldStatus != newStatus;
            log.info("Transaction accepted for: {}. New state = {} (changed: {})",
                    stateMachineResult.getMessage(), newStatus, stateChanged);
            return new StateTransitionResult<>(newStatus, stateChanged);
        } else {
            log.error("Transaction failed for: {}.", stateMachineResult.getMessage());
            throw new IllegalStateException("Transition failed for " + stateMachineResult.getMessage());
        }
    }

    /**
     * Reads the ids of the status lists changed by the actions of the last transition, see
     * {@link CredentialStateMachineConfig#CHANGED_STATUS_LISTS_VARIABLE}.
     */
    private static List<UUID> changedStatusListIds(
            StateMachine<CredentialStatusManagementType, CredentialStateMachineConfig.CredentialManagementEvent> stateMachine) {
        var changed = stateMachine.getExtendedState().getVariables()
                .get(CredentialStateMachineConfig.CHANGED_STATUS_LISTS_VARIABLE);
        if (changed instanceof List<?> ids) {
            return ids.stream().map(UUID.class::cast).toList();
        }
        return List.of();
    }

    /**
     * Result of a state transition containing the new status, whether it changed and the ids of the status lists whose
     * content was changed by the transition (empty if none). Changed status lists still have to be published to the
     * status registry once the surrounding transaction has been committed.
     */
    public record StateTransitionResult<T>(T newStatus, boolean changed, List<UUID> changedStatusListIds) {

        public StateTransitionResult {
            changedStatusListIds = changedStatusListIds == null ? List.of() : List.copyOf(changedStatusListIds);
        }

        public StateTransitionResult(T newStatus, boolean changed) {
            this(newStatus, changed, List.of());
        }
    }
}
