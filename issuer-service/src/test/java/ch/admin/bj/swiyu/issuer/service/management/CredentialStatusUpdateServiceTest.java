package ch.admin.bj.swiyu.issuer.service.management;

import ch.admin.bj.swiyu.issuer.domain.callback.CallbackEventTrigger;
import ch.admin.bj.swiyu.issuer.dto.callback.CallbackErrorEventTypeDto;
import ch.admin.bj.swiyu.issuer.dto.credentialofferstatus.CredentialStatusTypeDto;
import ch.admin.bj.swiyu.issuer.dto.credentialofferstatus.UpdateCredentialStatusRequestTypeDto;
import ch.admin.bj.swiyu.issuer.dto.credentialofferstatus.UpdateStatusResponseDto;
import ch.admin.bj.swiyu.issuer.service.statuslist.StatusListPublicationResult;
import ch.admin.bj.swiyu.issuer.service.statuslist.StatusListPublicationService;
import ch.admin.bj.swiyu.issuer.service.webhook.WebhookEventProducer;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.InOrder;

import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link CredentialStatusUpdateService}: publication after the status change and reporting of a pending
 * publication.
 */
class CredentialStatusUpdateServiceTest {

    private CredentialManagementService credentialManagementService;
    private StatusListPublicationService statusListPublicationService;
    private WebhookEventProducer webhookEventProducer;
    private CredentialStatusUpdateService service;

    private final UUID managementId = UUID.randomUUID();

    @BeforeEach
    void setUp() {
        credentialManagementService = mock(CredentialManagementService.class);
        statusListPublicationService = mock(StatusListPublicationService.class);
        webhookEventProducer = mock(WebhookEventProducer.class);
        service = new CredentialStatusUpdateService(
                credentialManagementService, statusListPublicationService, webhookEventProducer);
    }

    @Test
    void updateCredentialStatus_whenNoStatusListChanged_returnsResponseWithoutPublishing() {
        var response = response(null);
        when(credentialManagementService.updateCredentialStatus(managementId, UpdateCredentialStatusRequestTypeDto.CANCELLED))
                .thenReturn(response);

        var result = service.updateCredentialStatus(managementId, UpdateCredentialStatusRequestTypeDto.CANCELLED);

        assertThat(result.getPublicationPending()).isNull();
        verifyNoInteractions(statusListPublicationService, webhookEventProducer);
    }

    @Test
    void updateCredentialStatus_whenPublicationSucceeds_publishesAfterStatusChangeWithoutPendingFlag() {
        var statusLists = List.of(UUID.randomUUID(), UUID.randomUUID());
        when(credentialManagementService.updateCredentialStatus(managementId, UpdateCredentialStatusRequestTypeDto.REVOKED))
                .thenReturn(response(statusLists));
        when(statusListPublicationService.publish(statusLists)).thenReturn(StatusListPublicationResult.completed());

        var result = service.updateCredentialStatus(managementId, UpdateCredentialStatusRequestTypeDto.REVOKED);

        assertThat(result.getPublicationPending()).isNull();
        assertThat(result.getStatusLists()).isEqualTo(statusLists);
        InOrder inOrder = inOrder(credentialManagementService, statusListPublicationService);
        inOrder.verify(credentialManagementService).updateCredentialStatus(managementId, UpdateCredentialStatusRequestTypeDto.REVOKED);
        inOrder.verify(statusListPublicationService).publish(statusLists);
        verifyNoInteractions(webhookEventProducer);
    }

    @Test
    void updateCredentialStatus_whenPublicationPending_flagsResponseAndEmitsErrorCallback() {
        var published = UUID.randomUUID();
        var rejected = UUID.randomUUID();
        when(credentialManagementService.updateCredentialStatus(managementId, UpdateCredentialStatusRequestTypeDto.REVOKED))
                .thenReturn(response(List.of(published, rejected)));
        when(statusListPublicationService.publish(List.of(published, rejected)))
                .thenReturn(new StatusListPublicationResult(Set.of(rejected)));

        var result = service.updateCredentialStatus(managementId, UpdateCredentialStatusRequestTypeDto.REVOKED);

        assertThat(result.getPublicationPending()).isTrue();
        assertThat(result.getCredentialStatus()).isEqualTo(CredentialStatusTypeDto.REVOKED);
        verify(webhookEventProducer).produceErrorEvent(
                eq(managementId),
                eq(CallbackErrorEventTypeDto.STATUS_LIST_UPDATE_FAILED),
                contains(rejected.toString()),
                eq(CallbackEventTrigger.CREDENTIAL_MANAGEMENT));
    }

    @Test
    void updateCredentialStatus_whenStatusChangeFails_doesNotPublish() {
        when(credentialManagementService.updateCredentialStatus(any(), any()))
                .thenThrow(new IllegalStateException("Transition failed"));

        assertThrows(IllegalStateException.class,
                () -> service.updateCredentialStatus(managementId, UpdateCredentialStatusRequestTypeDto.REVOKED));

        verifyNoInteractions(statusListPublicationService, webhookEventProducer);
    }

    private UpdateStatusResponseDto response(List<UUID> statusLists) {
        return UpdateStatusResponseDto.builder()
                .id(managementId)
                .credentialStatus(CredentialStatusTypeDto.REVOKED)
                .statusLists(statusLists)
                .build();
    }
}
