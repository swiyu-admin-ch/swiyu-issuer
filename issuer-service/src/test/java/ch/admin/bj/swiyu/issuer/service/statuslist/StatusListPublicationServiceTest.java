package ch.admin.bj.swiyu.issuer.service.statuslist;

import ch.admin.bj.swiyu.issuer.common.config.ApplicationProperties;
import ch.admin.bj.swiyu.issuer.common.config.StatusListProperties;
import ch.admin.bj.swiyu.issuer.common.exception.UpdateStatusListException;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.StatusList;
import ch.admin.bj.swiyu.issuer.service.statuslist.StatusListPublicationStateService.PublicationSnapshot;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.InOrder;

import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeast;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link StatusListPublicationService}: lock handling, recording of the published version, reporting of
 * pending lists and the republication after a late upload.
 */
class StatusListPublicationServiceTest {

    private static final Duration LEASE = Duration.ofSeconds(60);

    private ApplicationProperties applicationProperties;
    private StatusListProperties statusListProperties;
    private StatusListPublicationStateService stateService;
    private StatusListPersistenceService persistenceService;
    private StatusListPublicationService publicationService;

    @BeforeEach
    void setUp() {
        applicationProperties = mock(ApplicationProperties.class);
        statusListProperties = mock(StatusListProperties.class);
        stateService = mock(StatusListPublicationStateService.class);
        persistenceService = mock(StatusListPersistenceService.class);
        when(statusListProperties.getPublicationLockWait()).thenReturn(Duration.ZERO);
        when(statusListProperties.getPublicationLockLease()).thenReturn(LEASE);
        publicationService = new StatusListPublicationService(
                applicationProperties, statusListProperties, stateService, persistenceService);
    }

    @Test
    void publish_whenSynchronizationDisabled_doesNotPublish() {
        when(applicationProperties.isAutomaticStatusListSynchronizationDisabled()).thenReturn(true);

        var result = publicationService.publish(List.of(UUID.randomUUID()));

        assertThat(result.isPending()).isFalse();
        verifyNoInteractions(stateService, persistenceService);
    }

    @Test
    void publish_whenNothingPending_doesNotLockOrUpload() {
        var statusListId = UUID.randomUUID();
        when(stateService.isPublicationPending(statusListId)).thenReturn(false);

        var result = publicationService.publish(List.of(statusListId));

        assertThat(result.isPending()).isFalse();
        verify(stateService, never()).tryLock(any(), any(), any());
        verifyNoInteractions(persistenceService);
    }

    @Test
    void publish_whenLockAcquired_uploadsCurrentStateAndRecordsReadVersion() {
        var statusList = givenPendingStatusList(7, 5);
        when(stateService.tryLock(eq(statusList.getId()), any(), eq(LEASE))).thenReturn(true);
        when(stateService.completeAndUnlock(eq(statusList.getId()), any(), eq(7L))).thenReturn(true);

        var result = publicationService.publish(List.of(statusList.getId()));

        assertThat(result.isPending()).isFalse();
        InOrder inOrder = inOrder(stateService, persistenceService);
        inOrder.verify(stateService).tryLock(eq(statusList.getId()), any(), eq(LEASE));
        inOrder.verify(stateService).loadSnapshot(statusList.getId());
        inOrder.verify(persistenceService).publishToRegistry(statusList);
        inOrder.verify(stateService).completeAndUnlock(eq(statusList.getId()), any(), eq(7L));
        verify(stateService, never()).requestRepublication(any());
    }

    @Test
    void publish_whenPublishedByAnotherUploadBeforeLocking_releasesLockWithoutUpload() {
        var statusListId = UUID.randomUUID();
        when(stateService.isPublicationPending(statusListId)).thenReturn(true);
        when(stateService.tryLock(eq(statusListId), any(), eq(LEASE))).thenReturn(true);
        when(stateService.loadSnapshot(statusListId))
                .thenReturn(Optional.of(new PublicationSnapshot(statusList(statusListId), 3, 3)));

        var result = publicationService.publish(List.of(statusListId));

        assertThat(result.isPending()).isFalse();
        verify(stateService).unlock(eq(statusListId), any());
        verifyNoInteractions(persistenceService);
    }

    @Test
    void publish_whenUploadFails_releasesLockAndReportsListAsPending() {
        var statusList = givenPendingStatusList(2, 1);
        when(stateService.tryLock(eq(statusList.getId()), any(), eq(LEASE))).thenReturn(true);
        when(stateService.unlock(eq(statusList.getId()), any())).thenReturn(true);
        doThrow(new UpdateStatusListException("registry unavailable"))
                .when(persistenceService).publishToRegistry(statusList);

        var result = publicationService.publish(List.of(statusList.getId()));

        assertThat(result.pendingStatusListIds()).containsExactly(statusList.getId());
        verify(stateService).unlock(eq(statusList.getId()), any());
        verify(stateService, never()).completeAndUnlock(any(), any(), anyLong());
        verify(stateService, never()).requestRepublication(any());
    }

    @Test
    void publish_whenUploadFailsAfterLockWasTakenOver_requestsRepublication() {
        var statusList = givenPendingStatusList(2, 1);
        when(stateService.tryLock(eq(statusList.getId()), any(), eq(LEASE))).thenReturn(true);
        when(stateService.unlock(eq(statusList.getId()), any())).thenReturn(false);
        doThrow(new UpdateStatusListException("read timeout"))
                .when(persistenceService).publishToRegistry(statusList);

        var result = publicationService.publish(List.of(statusList.getId()));

        assertThat(result.pendingStatusListIds()).containsExactly(statusList.getId());
        verify(stateService).requestRepublication(statusList.getId());
    }

    @Test
    void publish_whenLockHeldLongerThanWaitTime_reportsPendingWithoutUpload() {
        var statusListId = UUID.randomUUID();
        when(statusListProperties.getPublicationLockWait()).thenReturn(Duration.ofMillis(250));
        when(stateService.isPublicationPending(statusListId)).thenReturn(true);
        when(stateService.tryLock(eq(statusListId), any(), eq(LEASE))).thenReturn(false);

        var result = publicationService.publish(List.of(statusListId));

        assertThat(result.pendingStatusListIds()).containsExactly(statusListId);
        verify(stateService, atLeast(2)).tryLock(eq(statusListId), any(), eq(LEASE));
        verifyNoInteractions(persistenceService);
    }

    @Test
    void publish_whenLockIsReleasedWithinWaitTime_uploads() {
        var statusList = givenPendingStatusList(4, 3);
        when(statusListProperties.getPublicationLockWait()).thenReturn(Duration.ofSeconds(5));
        when(stateService.tryLock(eq(statusList.getId()), any(), eq(LEASE))).thenReturn(false, false, true);
        when(stateService.completeAndUnlock(eq(statusList.getId()), any(), eq(4L))).thenReturn(true);

        var result = publicationService.publish(List.of(statusList.getId()));

        assertThat(result.isPending()).isFalse();
        verify(stateService, times(3)).tryLock(eq(statusList.getId()), any(), eq(LEASE));
        verify(persistenceService).publishToRegistry(statusList);
    }

    @Test
    void publish_whenLockWasTakenOverDuringUpload_requestsRepublicationAndPublishesAgain() {
        var statusList = statusList(UUID.randomUUID());
        when(stateService.isPublicationPending(statusList.getId())).thenReturn(true);
        when(stateService.tryLock(eq(statusList.getId()), any(), eq(LEASE))).thenReturn(true);
        when(stateService.loadSnapshot(statusList.getId())).thenReturn(
                Optional.of(new PublicationSnapshot(statusList, 5, 4)),
                Optional.of(new PublicationSnapshot(statusList, 7, 6)));
        // first upload finishes after its lease has been taken over, the second one in time
        when(stateService.completeAndUnlock(eq(statusList.getId()), any(), eq(5L))).thenReturn(false);
        when(stateService.completeAndUnlock(eq(statusList.getId()), any(), eq(7L))).thenReturn(true);

        var result = publicationService.publish(List.of(statusList.getId()));

        assertThat(result.isPending()).isFalse();
        InOrder inOrder = inOrder(stateService, persistenceService);
        inOrder.verify(stateService).completeAndUnlock(eq(statusList.getId()), any(), eq(5L));
        inOrder.verify(stateService).requestRepublication(statusList.getId());
        inOrder.verify(persistenceService).publishToRegistry(statusList);
        inOrder.verify(stateService).completeAndUnlock(eq(statusList.getId()), any(), eq(7L));
    }

    @Test
    void publish_whenOneOfSeveralListsFails_reportsOnlyThatListAsPending() {
        var published = givenPendingStatusList(2, 1);
        var rejected = givenPendingStatusList(2, 1);
        when(stateService.tryLock(any(), any(), eq(LEASE))).thenReturn(true);
        when(stateService.completeAndUnlock(eq(published.getId()), any(), eq(2L))).thenReturn(true);
        when(stateService.unlock(eq(rejected.getId()), any())).thenReturn(true);
        doThrow(new UpdateStatusListException("rejected"))
                .when(persistenceService).publishToRegistry(rejected);

        var result = publicationService.publish(List.of(published.getId(), rejected.getId()));

        assertThat(result.pendingStatusListIds()).containsExactly(rejected.getId());
        verify(persistenceService).publishToRegistry(published);
        verify(stateService).completeAndUnlock(eq(published.getId()), any(), eq(2L));
    }

    @Test
    void publish_whenDatabaseFails_reportsListAsPendingInsteadOfThrowing() {
        var statusListId = UUID.randomUUID();
        when(stateService.isPublicationPending(statusListId)).thenThrow(new IllegalStateException("db down"));

        var result = publicationService.publish(List.of(statusListId));

        assertThat(result.pendingStatusListIds()).containsExactly(statusListId);
        verifyNoInteractions(persistenceService);
    }

    @Test
    void publishPending_whenListsPending_publishesEachWithoutWaitingForLocks() {
        var free = givenPendingStatusList(3, 2);
        var locked = givenPendingStatusList(3, 2);
        when(statusListProperties.getPublicationLockWait()).thenReturn(Duration.ofSeconds(30));
        when(stateService.findPendingStatusListIds()).thenReturn(List.of(free.getId(), locked.getId()));
        when(stateService.tryLock(eq(free.getId()), any(), eq(LEASE))).thenReturn(true);
        when(stateService.tryLock(eq(locked.getId()), any(), eq(LEASE))).thenReturn(false);
        when(stateService.completeAndUnlock(eq(free.getId()), any(), eq(3L))).thenReturn(true);

        var result = publicationService.publishPending();

        assertThat(result.pendingStatusListIds()).isEqualTo(Set.of(locked.getId()));
        verify(stateService, times(1)).tryLock(eq(locked.getId()), any(), eq(LEASE));
        verify(persistenceService).publishToRegistry(free);
        verify(persistenceService, never()).publishToRegistry(locked);
    }

    @Test
    void publishPending_whenSynchronizationDisabled_doesNothing() {
        when(applicationProperties.isAutomaticStatusListSynchronizationDisabled()).thenReturn(true);

        var result = publicationService.publishPending();

        assertThat(result.isPending()).isFalse();
        verifyNoInteractions(stateService, persistenceService);
    }

    private StatusList givenPendingStatusList(long contentVersion, long publishedVersion) {
        var statusList = statusList(UUID.randomUUID());
        when(stateService.isPublicationPending(statusList.getId())).thenReturn(true);
        when(stateService.loadSnapshot(statusList.getId()))
                .thenReturn(Optional.of(new PublicationSnapshot(statusList, contentVersion, publishedVersion)));
        return statusList;
    }

    private static StatusList statusList(UUID id) {
        return StatusList.builder()
                .id(id)
                .uri("https://example.com/" + id)
                .statusZipped("irrelevant")
                .maxLength(8)
                .build();
    }
}
