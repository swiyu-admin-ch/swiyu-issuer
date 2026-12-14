package ch.admin.bj.swiyu.issuer.service;

import ch.admin.bj.swiyu.issuer.domain.credentialoffer.statemachine.CredentialManagementAction;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.statemachine.CredentialOfferAction;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.statemachine.CredentialStateMachineConfig;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.statemachine.CredentialStateMachineFactory;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.statemachine.EventProducerAction;
import ch.admin.bj.swiyu.issuer.dto.credentialofferstatus.UpdateStatusResponseDto;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.*;
import ch.admin.bj.swiyu.issuer.service.persistence.CredentialPersistenceService;
import ch.admin.bj.swiyu.issuer.service.statuslist.StatusListPersistenceService;
import ch.admin.bj.swiyu.issuer.service.webhook.EventProducerService;
import ch.admin.bj.swiyu.issuer.service.webhook.OfferStateChangeEvent;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;
import org.springframework.context.ApplicationEventPublisher;
import tools.jackson.databind.ObjectMapper;

import java.util.List;
import java.util.Random;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class CredentialStateServiceTest {

    private static final Random rand = new Random();
    @Mock
    private CredentialStateMachine credentialStateMachine;
    @Mock
    private CredentialPersistenceService persistenceService;
    @Mock
    private StatusListPersistenceService statusListPersistenceService;
    private CredentialStateService stateService;
    private AutoCloseable mocks;

    @BeforeEach
    void setUp() {
        mocks = MockitoAnnotations.openMocks(this);
        stateService = new CredentialStateService(
                credentialStateMachine,
                persistenceService,
                statusListPersistenceService);
    }

    @AfterEach
    void tearDown() throws Exception {
        if (mocks != null) {
            mocks.close();
        }
    }

    /**
     * Happy path: expiring an offer must send EXPIRE to the state machine and persist the updated offer.
     * The state-change event is published by the EXPIRE transition action (covered by CredentialStateMachineTest).
     */
    @Test
    void expireOfferAndPublish_shouldExpireAndPersistOffer() {
        var mgmt = CredentialManagement.builder().id(UUID.randomUUID()).build();
        var offerId = UUID.randomUUID();
        var offer = CredentialOffer.builder()
                .id(offerId)
                .credentialManagement(mgmt)
                .credentialStatus(CredentialOfferStatusType.OFFERED)
                .build();

        doAnswer(invocation -> {
            // simulate that state machine updates the offer status
            offer.setCredentialOfferStatusJustForTestUsage(CredentialOfferStatusType.EXPIRED);
            return null;
        }).when(credentialStateMachine)
                .sendEventAndUpdateStatus(eq(offer), eq(CredentialStateMachineConfig.CredentialOfferEvent.EXPIRE));
        when(persistenceService.saveCredentialOffer(offer)).thenReturn(offer);

        var result = stateService.expireOfferAndPublish(offer);

        assertSame(offer, result);
        verify(credentialStateMachine, times(1)).sendEventAndUpdateStatus(
                eq(offer), eq(CredentialStateMachineConfig.CredentialOfferEvent.EXPIRE));
        verify(persistenceService, times(1)).saveCredentialOffer(offer);
    }

    /**
     * Verifies that expiring an offer publishes exactly one state-change event.
     *
     * <p>The event is produced by the {@code EXPIRE} transition action. A second explicit publication from
     * {@link CredentialStateService} would duplicate webhooks, so the count is part of the contract.</p>
     */
    @Test
    void expireOfferAndPublish_publishesExactlyOneStateChangeEvent() {
        var applicationEventPublisher = mock(ApplicationEventPublisher.class);
        var eventProducerService = new EventProducerService(applicationEventPublisher, new ObjectMapper());
        var eventActions = new EventProducerAction(eventProducerService);
        var managementActions = new CredentialManagementAction(persistenceService, statusListPersistenceService);
        var realStateMachine = new CredentialStateMachine(
                new CredentialStateMachineFactory(eventActions, new CredentialOfferAction(), managementActions));
        var service = new CredentialStateService(realStateMachine, persistenceService, statusListPersistenceService);

        var offer = CredentialOffer.builder()
                .id(UUID.randomUUID())
                .credentialStatus(CredentialOfferStatusType.OFFERED)
                .build();
        when(persistenceService.saveCredentialOffer(offer)).thenReturn(offer);

        service.expireOfferAndPublish(offer);

        var eventCaptor = ArgumentCaptor.forClass(OfferStateChangeEvent.class);
        verify(applicationEventPublisher, times(1)).publishEvent(eventCaptor.capture());
        assertEquals(offer.getId(), eventCaptor.getValue().credentialOfferId());
        assertEquals(CredentialOfferStatusType.EXPIRED, eventCaptor.getValue().newState());
    }

    /**
     * Happy path: marking an offer as ready should send READY to the state machine.
     */
    @Test
    void markOfferAsReady_shouldUpdateState() {
        var offer = CredentialOffer.builder()
                .id(UUID.randomUUID())
                .credentialStatus(CredentialOfferStatusType.DEFERRED)
                .build();

        stateService.markOfferAsReady(offer);

        verify(credentialStateMachine, times(1)).sendEventAndUpdateStatus(
                eq(offer), eq(CredentialStateMachineConfig.CredentialOfferEvent.READY));
    }


    /**
     * Happy path: post-issuance status change triggers status list update + management persistence.
     */
    @Test
    void handleStatusChangeForPostIssuanceProcess_shouldUpdateStatusListsAndPersistManagementWhenChanged() {
        var offers = List.of(CredentialOfferStatusType.ISSUED, CredentialOfferStatusType.ISSUED, CredentialOfferStatusType.EXPIRED, CredentialOfferStatusType.CANCELLED, CredentialOfferStatusType.REQUESTED)
                .stream().map(state -> CredentialOffer.builder().id(UUID.randomUUID()).credentialStatus(state).build())
                .collect(Collectors.toSet());

        var mgmt = CredentialManagement.builder()
                .id(UUID.randomUUID())
                .credentialOffers(offers)
                .credentialManagementStatus(CredentialStatusManagementType.ISSUED)
                .build();

        when(credentialStateMachine.sendEventAndUpdateStatus(eq(mgmt), any()))
                .thenReturn(new CredentialStateMachine.StateTransitionResult<CredentialStatusManagementType>(CredentialStatusManagementType.REVOKED, true));

        when(credentialStateMachine.sendEventAndUpdateStatus(any(CredentialOffer.class), any()))
                .thenReturn(new CredentialStateMachine.StateTransitionResult<CredentialOfferStatusType>(CredentialOfferStatusType.OFFERED, true));

        var persistedStatuses = offers.stream().map(offer -> CredentialOfferStatus.builder()
                        .id(CredentialOfferStatusKey.builder()
                                .offerId(offer.getId())
                                .statusListId(UUID.randomUUID())
                                .index(rand.nextInt(10000))
                                .build()).build())
                .collect(Collectors.toSet());

        var offerIds = offers.stream().map(CredentialOffer::getId).toList();
        when(persistenceService.findCredentialOfferStatusesByOfferIds(eq(offerIds)))
                .thenReturn(persistedStatuses);

        var expectedStatusListIds = List.of(UUID.randomUUID());
        when(statusListPersistenceService.revoke(eq(persistedStatuses)))
                .thenReturn(expectedStatusListIds);

        when(persistenceService.saveCredentialManagement(eq(mgmt))).thenReturn(mgmt);

        UpdateStatusResponseDto response = stateService.handleStatusChange(
                mgmt,
                CredentialStateMachineConfig.CredentialManagementEvent.REVOKE,
                CredentialStateMachineConfig.CredentialOfferEvent.CANCEL);

        assertNotNull(response);
    }

    /**
     * The status lists changed by the management transition are returned, so that they can be published after the
     * transaction has been committed.
     */
    @Test
    void handleStatusChange_whenTransitionChangedStatusLists_returnsChangedStatusLists() {
        var mgmt = CredentialManagement.builder()
                .id(UUID.randomUUID())
                .credentialOffers(Set.of())
                .credentialManagementStatus(CredentialStatusManagementType.ISSUED)
                .build();
        var changedStatusLists = List.of(UUID.randomUUID(), UUID.randomUUID());
        when(credentialStateMachine.sendEventAndUpdateStatus(eq(mgmt), any()))
                .thenReturn(new CredentialStateMachine.StateTransitionResult<>(
                        CredentialStatusManagementType.REVOKED, true, changedStatusLists));

        var response = stateService.handleStatusChange(
                mgmt,
                CredentialStateMachineConfig.CredentialManagementEvent.REVOKE,
                CredentialStateMachineConfig.CredentialOfferEvent.CANCEL);

        assertEquals(changedStatusLists, response.getStatusLists());
    }

    @Test
    void handleStatusChange_whenNoStatusListChanged_returnsNoStatusLists() {
        var mgmt = CredentialManagement.builder()
                .id(UUID.randomUUID())
                .credentialOffers(Set.of())
                .credentialManagementStatus(CredentialStatusManagementType.ISSUED)
                .build();
        when(credentialStateMachine.sendEventAndUpdateStatus(eq(mgmt), any()))
                .thenReturn(new CredentialStateMachine.StateTransitionResult<>(CredentialStatusManagementType.ISSUED, false));

        var response = stateService.handleStatusChange(
                mgmt,
                CredentialStateMachineConfig.CredentialManagementEvent.ISSUE,
                null);

        assertNull(response.getStatusLists());
    }

}
