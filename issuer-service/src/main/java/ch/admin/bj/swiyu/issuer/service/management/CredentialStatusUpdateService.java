package ch.admin.bj.swiyu.issuer.service.management;

import ch.admin.bj.swiyu.issuer.domain.callback.CallbackEventTrigger;
import ch.admin.bj.swiyu.issuer.dto.callback.CallbackErrorEventTypeDto;
import ch.admin.bj.swiyu.issuer.dto.credentialofferstatus.UpdateCredentialStatusRequestTypeDto;
import ch.admin.bj.swiyu.issuer.dto.credentialofferstatus.UpdateStatusResponseDto;
import ch.admin.bj.swiyu.issuer.service.statuslist.StatusListPublicationService;
import ch.admin.bj.swiyu.issuer.service.webhook.WebhookEventProducer;
import jakarta.validation.constraints.NotNull;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.util.UUID;

/**
 * Changes the status of a credential and publishes the affected status lists ("commit first").
 *
 * <p>The status change, including the new status list content and its publication marker, is committed in one
 * transaction by {@link CredentialManagementService#updateCredentialStatus}. Only afterwards are the changed status
 * lists uploaded to the status registry. A failing upload therefore cannot undo a status change that other status
 * lists already show. If the upload fails, the change stays committed, the response is flagged with
 * {@code publication_pending}, a {@link CallbackErrorEventTypeDto#STATUS_LIST_UPDATE_FAILED} callback is emitted and
 * the publication is retried in the background.</p>
 *
 * <p>Deliberately not transactional: the upload must run after the commit.</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class CredentialStatusUpdateService {

    private final CredentialManagementService credentialManagementService;
    private final StatusListPublicationService statusListPublicationService;
    private final WebhookEventProducer webhookEventProducer;

    /**
     * Updates the status of the credential and publishes the status lists changed by it.
     *
     * @param credentialManagementId the id of the credential management
     * @param requestedNewStatus     the requested new status
     * @return the updated status; {@code publicationPending} is {@code true} if a changed status list could not be
     * published yet
     */
    public UpdateStatusResponseDto updateCredentialStatus(@NotNull UUID credentialManagementId,
                                                          @NotNull UpdateCredentialStatusRequestTypeDto requestedNewStatus) {
        var response = credentialManagementService.updateCredentialStatus(credentialManagementId, requestedNewStatus);

        var changedStatusLists = response.getStatusLists();
        if (changedStatusLists == null || changedStatusLists.isEmpty()) {
            return response;
        }

        var publication = statusListPublicationService.publish(changedStatusLists);
        if (publication.isPending()) {
            log.warn("Status of credential management {} changed to {}, but status lists {} are not published yet; "
                            + "publication is retried in the background",
                    credentialManagementId, response.getCredentialStatus(), publication.pendingStatusListIds());
            webhookEventProducer.produceErrorEvent(
                    credentialManagementId,
                    CallbackErrorEventTypeDto.STATUS_LIST_UPDATE_FAILED,
                    "Status changed to %s, but the status lists %s could not be published to the status registry yet. "
                            .formatted(response.getCredentialStatus(), publication.pendingStatusListIds())
                            + "The publication is retried automatically.",
                    CallbackEventTrigger.CREDENTIAL_MANAGEMENT);
            response.setPublicationPending(true);
        }
        return response;
    }
}
