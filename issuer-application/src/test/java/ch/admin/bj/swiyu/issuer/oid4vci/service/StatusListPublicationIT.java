package ch.admin.bj.swiyu.issuer.oid4vci.service;

import ch.admin.bj.swiyu.core.status.registry.client.api.StatusB2BV2Api;
import ch.admin.bj.swiyu.issuer.PostgreSQLContainerInitializer;
import ch.admin.bj.swiyu.issuer.domain.callback.CallbackEvent;
import ch.admin.bj.swiyu.issuer.domain.callback.CallbackEventRepository;
import ch.admin.bj.swiyu.issuer.domain.callback.CallbackEventType;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.CredentialManagement;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.CredentialManagementRepository;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.CredentialOfferRepository;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.CredentialOfferStatusRepository;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.CredentialStatusManagementType;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.StatusList;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.StatusListPublicationRepository;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.StatusListRepository;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.TokenStatusListBit;
import ch.admin.bj.swiyu.issuer.dto.callback.CallbackErrorEventTypeDto;
import ch.admin.bj.swiyu.issuer.dto.credentialofferstatus.UpdateCredentialStatusRequestTypeDto;
import ch.admin.bj.swiyu.issuer.infrastructure.scheduler.StatusListPublicationRetryScheduler;
import ch.admin.bj.swiyu.issuer.service.statuslist.StatusListPublicationStateService;
import ch.admin.bj.swiyu.statuslist.TokenStatusList;
import com.nimbusds.jwt.SignedJWT;
import org.awaitility.Awaitility;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.reactive.function.client.WebClientResponseException;
import org.testcontainers.junit.jupiter.Testcontainers;
import reactor.core.publisher.Mono;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static ch.admin.bj.swiyu.issuer.domain.credentialoffer.CredentialOfferStatusType.ISSUED;
import static ch.admin.bj.swiyu.issuer.oid4vci.infrastructure.web.controller.IssuanceTestUtils.updateStatus;
import static ch.admin.bj.swiyu.issuer.oid4vci.test.CredentialOfferTestData.createStatusList;
import static ch.admin.bj.swiyu.issuer.oid4vci.test.CredentialOfferTestData.createTestOffer;
import static ch.admin.bj.swiyu.issuer.oid4vci.test.CredentialOfferTestData.linkStatusList;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.reset;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Integration tests for the "commit first" publication of status changes to the status registry.
 *
 * <p>A revocation which affects two status lists is committed in one transaction (status, status bits and publication
 * marker). The lists are uploaded only afterwards; an upload failure leaves the change committed, answers with HTTP 202
 * and {@code publication_pending: true}, emits a {@code STATUS_LIST_UPDATE_FAILED} callback and keeps the list pending
 * until the retry job publishes it. Covered boundary conditions:</p>
 * <ul>
 *   <li>the registry rejects one of two lists (partial failure),</li>
 *   <li>the registry is unavailable and recovers later,</li>
 *   <li>the publication lock of a list is held by a frozen instance,</li>
 *   <li>no status list row lock is held while uploading,</li>
 *   <li>the lease semantics of the publication lock against the real database.</li>
 * </ul>
 */
@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
@ActiveProfiles("test")
@ContextConfiguration(initializers = PostgreSQLContainerInitializer.class)
class StatusListPublicationIT {

    private static final int STATUS_LIST_SIZE_LIMIT = 204800;
    private static final int INDEX_IN_FIRST_LIST = 3;
    private static final int INDEX_IN_SECOND_LIST = 7;

    @Autowired
    private MockMvc mock;
    @Autowired
    private StatusListRepository statusListRepository;
    @Autowired
    private StatusListPublicationRepository publicationRepository;
    @Autowired
    private StatusListPublicationStateService publicationStateService;
    @Autowired
    private StatusListPublicationRetryScheduler retryScheduler;
    @Autowired
    private CredentialOfferRepository credentialOfferRepository;
    @Autowired
    private CredentialOfferStatusRepository credentialOfferStatusRepository;
    @Autowired
    private CredentialManagementRepository credentialManagementRepository;
    @Autowired
    private CallbackEventRepository callbackEventRepository;
    @Autowired
    private TransactionTemplate transactionTemplate;

    @MockitoBean
    private StatusB2BV2Api statusB2BV2Api;

    private StatusList firstList;
    private StatusList secondList;
    private CredentialManagement issuedManagement;
    private final List<Upload> uploads = Collections.synchronizedList(new ArrayList<>());

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("webhook.callback-uri", () -> "http://localhost/callback");
        registry.add("application.status-list.publication-lock-wait", () -> "500ms");
    }

    @BeforeEach
    void setUp() throws IOException {
        reset(statusB2BV2Api);
        uploads.clear();
        givenRegistryAccepts();

        callbackEventRepository.deleteAll();
        credentialOfferStatusRepository.deleteAll();
        credentialOfferRepository.deleteAll();
        credentialManagementRepository.deleteAll();
        statusListRepository.deleteAll();

        firstList = statusListRepository.save(createStatusList());
        secondList = statusListRepository.save(createStatusList());
        issuedManagement = createIssuedManagementOnBothLists();
    }

    /**
     * The registry rejects the second of two lists. The revocation must stay committed in both lists (so the first,
     * already uploaded list and the database agree), the response is 202 with {@code publication_pending}, only the
     * rejected list stays pending, and both the status change and the error callback are emitted.
     */
    @Test
    void givenRegistryRejectsOneOfTwoLists_whenRevoking_thenChangeIsCommittedAndOnlyRejectedListIsPending() throws Exception {
        givenRegistryRejects(secondList);

        updateStatus(mock, issuedManagement.getId().toString(), UpdateCredentialStatusRequestTypeDto.REVOKED)
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.status").value("REVOKED"))
                .andExpect(jsonPath("$.publication_pending").value(true))
                .andExpect(jsonPath("$.status_lists.length()").value(2));

        assertManagementStatus(CredentialStatusManagementType.REVOKED);
        assertStoredBit(firstList, INDEX_IN_FIRST_LIST, TokenStatusListBit.REVOKE);
        assertStoredBit(secondList, INDEX_IN_SECOND_LIST, TokenStatusListBit.REVOKE);
        assertThat(lastSuccessfulUploadBit(firstList, INDEX_IN_FIRST_LIST)).isEqualTo(TokenStatusListBit.REVOKE.getValue());
        assertThat(publicationStateService.isPublicationPending(firstList.getId())).isFalse();
        assertThat(publicationStateService.isPublicationPending(secondList.getId())).isTrue();

        var events = awaitCallbackEvents(2);
        assertThat(events).anyMatch(e -> e.getType() == CallbackEventType.VC_STATUS_CHANGED
                && e.getEvent().equals(CredentialStatusManagementType.REVOKED.name()));
        assertThat(events).anyMatch(e -> e.getType() == CallbackEventType.ERROR
                && e.getEvent().equals(CallbackErrorEventTypeDto.STATUS_LIST_UPDATE_FAILED.name())
                && e.getSubjectId().equals(issuedManagement.getId())
                && e.getEventDescription().contains(secondList.getId().toString()));
    }

    /**
     * The registry is unavailable during the revocation and recovers afterwards. The retry job must publish the
     * current database state of both lists, after which no list is pending anymore.
     */
    @Test
    void givenRegistryUnavailableThenRecovers_whenRetryJobRuns_thenLatestStateIsPublished() throws Exception {
        givenRegistryRejects(firstList, secondList);

        updateStatus(mock, issuedManagement.getId().toString(), UpdateCredentialStatusRequestTypeDto.REVOKED)
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.publication_pending").value(true));
        assertThat(publicationStateService.findPendingStatusListIds())
                .containsExactlyInAnyOrder(firstList.getId(), secondList.getId());

        givenRegistryAccepts();
        retryScheduler.retryPendingPublications();

        assertThat(publicationStateService.findPendingStatusListIds()).isEmpty();
        assertThat(lastSuccessfulUploadBit(firstList, INDEX_IN_FIRST_LIST)).isEqualTo(TokenStatusListBit.REVOKE.getValue());
        assertThat(lastSuccessfulUploadBit(secondList, INDEX_IN_SECOND_LIST)).isEqualTo(TokenStatusListBit.REVOKE.getValue());
        assertManagementStatus(CredentialStatusManagementType.REVOKED);
    }

    /**
     * The registry works: the status change is answered with 200, without {@code publication_pending}, and nothing is
     * left pending.
     */
    @Test
    void givenRegistryAvailable_whenSuspending_thenRespondsOkAndNothingIsPending() throws Exception {
        updateStatus(mock, issuedManagement.getId().toString(), UpdateCredentialStatusRequestTypeDto.SUSPENDED)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("SUSPENDED"))
                .andExpect(jsonPath("$.publication_pending").doesNotExist());

        assertThat(publicationStateService.findPendingStatusListIds()).isEmpty();
        assertThat(lastSuccessfulUploadBit(firstList, INDEX_IN_FIRST_LIST)).isEqualTo(TokenStatusListBit.SUSPEND.getValue());
        assertThat(lastSuccessfulUploadBit(secondList, INDEX_IN_SECOND_LIST)).isEqualTo(TokenStatusListBit.SUSPEND.getValue());
    }

    /**
     * Another (frozen) instance holds the publication lock of the first list. The request waits for the configured
     * lock wait time only, then answers 202 without uploading that list. Once the lease of the frozen instance has
     * expired, the retry job takes the lock over and publishes the list.
     */
    @Test
    void givenPublicationLockHeldByFrozenInstance_whenRevoking_thenRespondsAcceptedAndRetryJobTakesOverAfterLease() throws Exception {
        givenPublicationRecord(firstList);
        assertThat(publicationStateService.tryLock(firstList.getId(), UUID.randomUUID(), Duration.ofSeconds(2))).isTrue();

        var started = System.nanoTime();
        updateStatus(mock, issuedManagement.getId().toString(), UpdateCredentialStatusRequestTypeDto.REVOKED)
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.publication_pending").value(true));
        assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(Duration.ofSeconds(5));
        assertThat(uploadsOf(firstList)).isEmpty();
        assertThat(uploadsOf(secondList)).hasSize(1);

        Awaitility.await()
                .atMost(Duration.ofSeconds(10))
                .pollInterval(Duration.ofMillis(250))
                .untilAsserted(() -> {
                    retryScheduler.retryPendingPublications();
                    assertThat(publicationStateService.isPublicationPending(firstList.getId())).isFalse();
                });
        assertThat(lastSuccessfulUploadBit(firstList, INDEX_IN_FIRST_LIST)).isEqualTo(TokenStatusListBit.REVOKE.getValue());
    }

    /**
     * While a list is being uploaded, another transaction (e.g. a new offer reserving indexes) must be able to lock the
     * status list row, because the status change has already been committed.
     */
    @Test
    void givenUploadInProgress_whenAnotherTransactionLocksTheStatusList_thenItIsNotBlocked() throws Exception {
        var lockedDuringUpload = new AtomicBoolean(false);
        doAnswer(invocation -> {
            lockedDuringUpload.set(CompletableFuture
                    .supplyAsync(() -> transactionTemplate.execute(status ->
                            statusListRepository.findByIdForUpdate(firstList.getId()).isPresent()))
                    .get(5, TimeUnit.SECONDS));
            uploads.add(new Upload(firstList.getId(), invocation.getArgument(2), true));
            return Mono.empty();
        }).when(statusB2BV2Api).updateStatusListEntry(any(), eq(firstList.getId()), any());

        updateStatus(mock, issuedManagement.getId().toString(), UpdateCredentialStatusRequestTypeDto.REVOKED)
                .andExpect(status().isOk());

        assertThat(lockedDuringUpload).isTrue();
    }

    /**
     * Lease semantics of the native lock statements: a held lock cannot be taken, an expired one can, and the previous
     * owner can then neither record its upload nor release the lock.
     */
    @Test
    void givenExpiredLease_whenAnotherOwnerTakesOver_thenPreviousOwnerCannotCompleteOrUnlock() throws Exception {
        givenPublicationRecord(firstList);
        var frozenOwner = UUID.randomUUID();
        var newOwner = UUID.randomUUID();

        assertThat(publicationStateService.tryLock(firstList.getId(), frozenOwner, Duration.ofMillis(300))).isTrue();
        assertThat(publicationStateService.tryLock(firstList.getId(), newOwner, Duration.ofSeconds(30))).isFalse();
        Awaitility.await()
                .atMost(Duration.ofSeconds(5))
                .pollInterval(Duration.ofMillis(100))
                .until(() -> publicationStateService.tryLock(firstList.getId(), newOwner, Duration.ofSeconds(30)));

        assertThat(publicationStateService.completeAndUnlock(firstList.getId(), frozenOwner, 1)).isFalse();
        assertThat(publicationStateService.unlock(firstList.getId(), frozenOwner)).isFalse();
        assertThat(publicationStateService.completeAndUnlock(firstList.getId(), newOwner, 1)).isTrue();
        assertThat(publicationStateService.isPublicationPending(firstList.getId())).isFalse();

        publicationStateService.requestRepublication(firstList.getId());
        assertThat(publicationStateService.isPublicationPending(firstList.getId())).isTrue();
    }

    // doAnswer(..).when(..) instead of when(..).thenAnswer(..): re-stubbing must not invoke the previous answer
    private void givenRegistryAccepts() {
        doAnswer(invocation -> {
            uploads.add(new Upload(invocation.getArgument(1), invocation.getArgument(2), true));
            return Mono.empty();
        }).when(statusB2BV2Api).updateStatusListEntry(any(), any(), any());
    }

    private void givenRegistryRejects(StatusList... statusLists) {
        for (var statusList : statusLists) {
            doAnswer(invocation -> {
                uploads.add(new Upload(statusList.getId(), invocation.getArgument(2), false));
                return Mono.error(WebClientResponseException.create(HttpStatus.BAD_REQUEST.value(), "Bad Request",
                        new HttpHeaders(), "rejected".getBytes(StandardCharsets.UTF_8), StandardCharsets.UTF_8));
            }).when(statusB2BV2Api).updateStatusListEntry(any(), eq(statusList.getId()), any());
        }
    }

    private void givenPublicationRecord(StatusList statusList) {
        transactionTemplate.executeWithoutResult(status -> publicationRepository.incrementContentVersion(statusList.getId()));
        transactionTemplate.executeWithoutResult(status -> {
            var owner = UUID.randomUUID();
            publicationRepository.tryLock(statusList.getId(), owner, 60_000);
            publicationRepository.completeAndUnlock(statusList.getId(), owner, 1);
        });
    }

    private List<Upload> uploadsOf(StatusList statusList) {
        return uploads.stream().filter(upload -> upload.registryId().equals(statusList.getId())).toList();
    }

    private int lastSuccessfulUploadBit(StatusList statusList, int index) throws ParseException, IOException {
        var upload = uploadsOf(statusList).stream().filter(Upload::accepted).reduce((first, second) -> second)
                .orElseThrow(() -> new AssertionError("No successful upload of status list " + statusList.getId()));
        Map<String, Object> claim = SignedJWT.parse(upload.jwt()).getJWTClaimsSet().getJSONObjectClaim("status_list");
        var token = TokenStatusList.loadTokenStatusListToken(
                ((Number) claim.get("bits")).intValue(), (String) claim.get("lst"), STATUS_LIST_SIZE_LIMIT);
        return token.getStatus(index);
    }

    private void assertStoredBit(StatusList statusList, int index, TokenStatusListBit expected) throws IOException {
        var stored = statusListRepository.findById(statusList.getId()).orElseThrow();
        var token = TokenStatusList.loadTokenStatusListToken(
                (Integer) stored.getConfig().get("bits"), stored.getStatusZipped(), STATUS_LIST_SIZE_LIMIT);
        assertThat(token.getStatus(index)).isEqualTo(expected.getValue());
    }

    private void assertManagementStatus(CredentialStatusManagementType expected) {
        var reloaded = credentialManagementRepository.findById(issuedManagement.getId()).orElseThrow();
        assertThat(reloaded.getCredentialManagementStatus()).isEqualTo(expected);
    }

    private List<CallbackEvent> awaitCallbackEvents(int expectedCount) {
        Awaitility.await()
                .atMost(Duration.ofSeconds(5))
                .pollInterval(Duration.ofMillis(100))
                .until(() -> findAllCallbackEvents().size() >= expectedCount);
        return findAllCallbackEvents();
    }

    private List<CallbackEvent> findAllCallbackEvents() {
        return callbackEventRepository.findAllByTimestampBefore(Instant.now().plus(1, ChronoUnit.HOURS));
    }

    private CredentialManagement createIssuedManagementOnBothLists() {
        var management = credentialManagementRepository.save(CredentialManagement.builder()
                .id(UUID.randomUUID())
                .accessToken(UUID.randomUUID())
                .credentialManagementStatus(CredentialStatusManagementType.ISSUED)
                .accessTokenExpirationTimestamp(Instant.now().plusSeconds(120).getEpochSecond())
                .renewalRequestCnt(0)
                .renewalResponseCnt(0)
                .build());

        var offer = createTestOffer(UUID.randomUUID(), ISSUED, "university_example_sd_jwt");
        offer.setCredentialManagement(management);
        var savedOffer = credentialOfferRepository.save(offer);

        credentialOfferStatusRepository.save(linkStatusList(savedOffer, firstList, INDEX_IN_FIRST_LIST));
        credentialOfferStatusRepository.save(linkStatusList(savedOffer, secondList, INDEX_IN_SECOND_LIST));

        management.addCredentialOffer(savedOffer);
        return credentialManagementRepository.save(management);
    }

    private record Upload(UUID registryId, String jwt, boolean accepted) {
    }
}
