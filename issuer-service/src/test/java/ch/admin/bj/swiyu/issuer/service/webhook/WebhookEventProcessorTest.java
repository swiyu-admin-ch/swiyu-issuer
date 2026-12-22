package ch.admin.bj.swiyu.issuer.service.webhook;

import ch.admin.bj.swiyu.issuer.common.config.WebhookProperties;
import ch.admin.bj.swiyu.issuer.domain.callback.CallbackEvent;
import ch.admin.bj.swiyu.issuer.domain.callback.CallbackEventRepository;
import ch.admin.bj.swiyu.issuer.domain.callback.CallbackEventTrigger;
import ch.admin.bj.swiyu.issuer.domain.callback.CallbackEventType;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.InOrder;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.TransactionSystemException;
import org.springframework.transaction.support.SimpleTransactionStatus;
import org.springframework.web.reactive.function.client.ClientRequest;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.reactive.function.client.WebClientRequestException;
import reactor.core.publisher.Mono;

import java.net.ConnectException;
import java.net.URI;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Function;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link WebhookEventProcessor}. The HTTP transport is replaced by a stub exchange function, so the
 * real {@link WebClient} error handling decides between rejected and unreachable deliveries.
 */
class WebhookEventProcessorTest {

    private static final String CALLBACK_URI = "http://business-issuer.test/callback";
    private static final String API_KEY_HEADER = "x-api-key";
    private static final String API_KEY_VALUE = "secret";

    private final CallbackEventRepository callbackEventRepository = mock(CallbackEventRepository.class);
    private final PlatformTransactionManager transactionManager = mock(PlatformTransactionManager.class);
    private final Deque<Function<ClientRequest, Mono<ClientResponse>>> responses = new ArrayDeque<>();
    private final List<ClientRequest> requests = new ArrayList<>();
    private final WebhookProperties webhookProperties = new WebhookProperties();

    private WebhookEventProcessor webhookEventProcessor;

    @BeforeEach
    void setUp() {
        webhookProperties.setCallbackUri(CALLBACK_URI);
        webhookProperties.setApiKeyHeader(API_KEY_HEADER);
        webhookProperties.setApiKeyValue(API_KEY_VALUE);
        when(transactionManager.getTransaction(any())).thenAnswer(invocation -> new SimpleTransactionStatus());

        var webClient = WebClient.builder().exchangeFunction(this::exchange).build();
        webhookEventProcessor = new WebhookEventProcessor(
                webhookProperties, callbackEventRepository, webClient, transactionManager);
    }

    @Test
    void triggerProcessCallback_allEventsAccepted_deletesEachEventInItsOwnCommittedTransaction() {
        var events = givenPendingEvents(3);
        respondWith(accepted(), accepted(), accepted());

        webhookEventProcessor.triggerProcessCallback();

        InOrder inOrder = inOrder(transactionManager, callbackEventRepository);
        for (var event : events) {
            inOrder.verify(transactionManager).getTransaction(argThat(definition ->
                    definition != null
                            && definition.getPropagationBehavior() == TransactionDefinition.PROPAGATION_REQUIRES_NEW));
            inOrder.verify(callbackEventRepository).findByIdForUpdateSkipLocked(event.getId());
            inOrder.verify(callbackEventRepository).delete(event);
            inOrder.verify(transactionManager).commit(any());
        }
        verify(transactionManager, never()).rollback(any());
        assertThat(requests).hasSize(3).allSatisfy(request -> {
            assertThat(request.method()).isEqualTo(HttpMethod.POST);
            assertThat(request.url()).isEqualTo(URI.create(CALLBACK_URI));
            assertThat(request.headers().getFirst(API_KEY_HEADER)).isEqualTo(API_KEY_VALUE);
        });
    }

    @Test
    void triggerProcessCallback_receiverUnreachable_endsRoundAndKeepsEarlierEventsDeleted() {
        var events = givenPendingEvents(3);
        respondWith(accepted(), connectionRefused());

        webhookEventProcessor.triggerProcessCallback();

        assertThat(requests).hasSize(2);
        // The first event is deleted and committed before the second one is even locked
        InOrder inOrder = inOrder(transactionManager, callbackEventRepository);
        inOrder.verify(callbackEventRepository).delete(events[0]);
        inOrder.verify(transactionManager).commit(any());
        inOrder.verify(callbackEventRepository).findByIdForUpdateSkipLocked(events[1].getId());
        inOrder.verify(transactionManager).commit(any());
        // The failed event stays pending and the round ends before the third event
        verify(callbackEventRepository, never()).delete(events[1]);
        verify(callbackEventRepository, never()).findByIdForUpdateSkipLocked(events[2].getId());
        verify(callbackEventRepository, never()).delete(events[2]);
    }

    @Test
    void triggerProcessCallback_receiverAnswersWithErrorStatus_keepsEventAndContinuesWithNext() {
        var events = givenPendingEvents(2);
        respondWith(status(HttpStatus.INTERNAL_SERVER_ERROR), accepted());

        webhookEventProcessor.triggerProcessCallback();

        assertThat(requests).hasSize(2);
        verify(callbackEventRepository, never()).delete(events[0]);
        verify(callbackEventRepository).delete(events[1]);
        verify(transactionManager, times(2)).commit(any());
    }

    @Test
    void triggerProcessCallback_eventLockedByOtherInstance_endsRoundWithoutSending() {
        var events = givenPendingEvents(2);
        when(callbackEventRepository.findByIdForUpdateSkipLocked(events[0].getId())).thenReturn(Optional.empty());
        when(callbackEventRepository.existsById(events[0].getId())).thenReturn(true);

        webhookEventProcessor.triggerProcessCallback();

        assertThat(requests).isEmpty();
        verify(callbackEventRepository, never()).findByIdForUpdateSkipLocked(events[1].getId());
        verify(callbackEventRepository, never()).delete(any());
    }

    @Test
    void triggerProcessCallback_eventAlreadySentByOtherInstance_continuesWithNext() {
        var events = givenPendingEvents(2);
        when(callbackEventRepository.findByIdForUpdateSkipLocked(events[0].getId())).thenReturn(Optional.empty());
        when(callbackEventRepository.existsById(events[0].getId())).thenReturn(false);
        respondWith(accepted());

        webhookEventProcessor.triggerProcessCallback();

        assertThat(requests).hasSize(1);
        verify(callbackEventRepository).delete(events[1]);
    }

    @Test
    void triggerProcessCallback_commitFails_endsRoundAndKeepsRemainingEventsPending() {
        var events = givenPendingEvents(2);
        respondWith(accepted(), accepted());
        doThrow(new TransactionSystemException("connection terminated")).when(transactionManager).commit(any());

        webhookEventProcessor.triggerProcessCallback();

        assertThat(requests).hasSize(1);
        verify(callbackEventRepository, never()).findByIdForUpdateSkipLocked(events[1].getId());
    }

    @Test
    void triggerProcessCallback_noCallbackUri_doesNothing() {
        webhookProperties.setCallbackUri("");

        webhookEventProcessor.triggerProcessCallback();

        verifyNoInteractions(callbackEventRepository, transactionManager);
        assertThat(requests).isEmpty();
    }

    /**
     * Creates pending events with increasing timestamps and stubs the repository to return them oldest first.
     */
    private CallbackEvent[] givenPendingEvents(int count) {
        var now = Instant.now();
        var events = new CallbackEvent[count];
        for (int i = 0; i < count; i++) {
            events[i] = CallbackEvent.builder()
                    .subjectId(UUID.randomUUID())
                    .type(CallbackEventType.VC_STATUS_CHANGED)
                    .event("ISSUED")
                    .eventTrigger(CallbackEventTrigger.CREDENTIAL_OFFER)
                    .timestamp(now.plusMillis(i))
                    .build();
            when(callbackEventRepository.findByIdForUpdateSkipLocked(events[i].getId()))
                    .thenReturn(Optional.of(events[i]));
        }
        when(callbackEventRepository.findAllIdsOrderByTimestamp())
                .thenReturn(Arrays.stream(events).map(CallbackEvent::getId).toList());
        return events;
    }

    @SafeVarargs
    private void respondWith(Function<ClientRequest, Mono<ClientResponse>>... responseFactories) {
        responses.addAll(List.of(responseFactories));
    }

    private Mono<ClientResponse> exchange(ClientRequest request) {
        requests.add(request);
        var response = responses.poll();
        if (response == null) {
            throw new AssertionError("Unexpected callback request " + requests.size());
        }
        return response.apply(request);
    }

    private static Function<ClientRequest, Mono<ClientResponse>> accepted() {
        return status(HttpStatus.OK);
    }

    private static Function<ClientRequest, Mono<ClientResponse>> status(HttpStatus status) {
        return request -> Mono.just(ClientResponse.create(status).build());
    }

    private static Function<ClientRequest, Mono<ClientResponse>> connectionRefused() {
        return request -> Mono.error(new WebClientRequestException(
                new ConnectException("Connection refused"), request.method(), request.url(), request.headers()));
    }
}
