package ch.admin.bj.swiyu.issuer.service.statuslist;

import ch.admin.bj.swiyu.issuer.domain.credentialoffer.StatusList;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.StatusListPublicationRepository;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.StatusListPublicationRepository.PublicationVersions;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.StatusListRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.InOrder;

import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link StatusListPublicationStateService}.
 */
class StatusListPublicationStateServiceTest {

    private StatusListPublicationRepository publicationRepository;
    private StatusListRepository statusListRepository;
    private StatusListPublicationStateService stateService;

    @BeforeEach
    void setUp() {
        publicationRepository = mock(StatusListPublicationRepository.class);
        statusListRepository = mock(StatusListRepository.class);
        stateService = new StatusListPublicationStateService(publicationRepository, statusListRepository);
    }

    @Test
    void markChanged_whenIdsRepeatedAndUnordered_incrementsEachListOnceInStableOrder() {
        var first = UUID.fromString("00000000-0000-0000-0000-000000000001");
        var second = UUID.fromString("00000000-0000-0000-0000-000000000002");

        stateService.markChanged(List.of(second, first, second));

        InOrder inOrder = inOrder(publicationRepository);
        inOrder.verify(publicationRepository).incrementContentVersion(first);
        inOrder.verify(publicationRepository).incrementContentVersion(second);
        verifyNoMoreInteractions(publicationRepository);
    }

    @Test
    void tryLock_whenRowUpdated_returnsTrueAndPassesLeaseInMillis() {
        var statusListId = UUID.randomUUID();
        var owner = UUID.randomUUID();
        when(publicationRepository.tryLock(statusListId, owner, 30_000L)).thenReturn(1);

        assertThat(stateService.tryLock(statusListId, owner, Duration.ofSeconds(30))).isTrue();
    }

    @Test
    void tryLock_whenLockHeldByOtherOwner_returnsFalse() {
        var statusListId = UUID.randomUUID();
        var owner = UUID.randomUUID();
        when(publicationRepository.tryLock(statusListId, owner, 30_000L)).thenReturn(0);

        assertThat(stateService.tryLock(statusListId, owner, Duration.ofSeconds(30))).isFalse();
    }

    @Test
    void completeAndUnlock_whenLockTakenOver_returnsFalse() {
        var statusListId = UUID.randomUUID();
        var owner = UUID.randomUUID();
        when(publicationRepository.completeAndUnlock(statusListId, owner, 4L)).thenReturn(0);

        assertThat(stateService.completeAndUnlock(statusListId, owner, 4L)).isFalse();
    }

    @Test
    void loadSnapshot_whenRecordExists_readsVersionsBeforeStatusData() {
        var statusListId = UUID.randomUUID();
        var statusList = StatusList.builder().id(statusListId).uri("https://example.com/" + statusListId).build();
        when(publicationRepository.findVersions(statusListId)).thenReturn(Optional.of(versions(5, 3)));
        when(statusListRepository.findById(statusListId)).thenReturn(Optional.of(statusList));

        var snapshot = stateService.loadSnapshot(statusListId);

        assertThat(snapshot).isPresent();
        assertThat(snapshot.get().statusList()).isSameAs(statusList);
        assertThat(snapshot.get().contentVersion()).isEqualTo(5);
        assertThat(snapshot.get().isPublicationPending()).isTrue();
        InOrder inOrder = inOrder(publicationRepository, statusListRepository);
        inOrder.verify(publicationRepository).findVersions(statusListId);
        inOrder.verify(statusListRepository).findById(statusListId);
    }

    @Test
    void loadSnapshot_whenNoPublicationRecord_returnsEmptyWithoutLoadingStatusList() {
        var statusListId = UUID.randomUUID();
        when(publicationRepository.findVersions(statusListId)).thenReturn(Optional.empty());

        assertThat(stateService.loadSnapshot(statusListId)).isEmpty();
        verify(statusListRepository, never()).findById(statusListId);
    }

    @Test
    void isPublicationPending_whenNoPublicationRecord_returnsFalse() {
        var statusListId = UUID.randomUUID();
        when(publicationRepository.findVersions(statusListId)).thenReturn(Optional.empty());

        assertThat(stateService.isPublicationPending(statusListId)).isFalse();
    }

    private static PublicationVersions versions(long contentVersion, long publishedVersion) {
        return new PublicationVersions() {
            @Override
            public long getContentVersion() {
                return contentVersion;
            }

            @Override
            public long getPublishedVersion() {
                return publishedVersion;
            }
        };
    }
}
