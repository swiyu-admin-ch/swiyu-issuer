package ch.admin.bj.swiyu.issuer.oid4vci.service;

import ch.admin.bj.swiyu.issuer.PostgreSQLContainerInitializer;
import ch.admin.bj.swiyu.issuer.domain.callback.CallbackEventRepository;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.CredentialOfferStatusType;
import ch.admin.bj.swiyu.issuer.dto.callback.CallbackEventTypeDto;
import ch.admin.bj.swiyu.issuer.dto.callback.WebhookCallbackDto;
import ch.admin.bj.swiyu.issuer.dto.credentialofferstatus.CredentialStatusTypeDto;
import ch.admin.bj.swiyu.issuer.service.webhook.WebhookEventProcessor;
import ch.admin.bj.swiyu.issuer.service.webhook.WebhookEventProducer;
import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.QueueDispatcher;
import okhttp3.mockwebserver.RecordedRequest;
import okhttp3.mockwebserver.SocketPolicy;
import org.assertj.core.api.Assertions;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.scheduling.config.ScheduledTask;
import org.springframework.scheduling.config.ScheduledTaskHolder;
import org.springframework.scheduling.config.TaskExecutionOutcome;
import org.springframework.test.context.*;
import org.springframework.transaction.support.TransactionTemplate;
import org.testcontainers.junit.jupiter.Testcontainers;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.logging.LogManager;

import static org.assertj.core.api.AssertionsForClassTypes.assertThat;

/**
 * Collection of flows we expect a callback
 */
@SpringBootTest
@Testcontainers
@ActiveProfiles("test")
@ContextConfiguration(initializers = PostgreSQLContainerInitializer.class)
// Effectively disables the @Scheduled background tick of WebhookEventProcessor for this
// test class only: an interval of 1h means the initialDelay=0 tick still fires once at
// context start (cleanUp() waits for it to finish), but no further tick races
// with the explicit triggerCallBackProcess() calls below.
@TestPropertySource(properties = "webhook.callback-interval=3600000")
@ExtendWith(OutputCaptureExtension.class)
class WebhookIT {
    static final String API_KEY_HEADER = "x-api-key";
    static final String API_KEY_VALUE = "1235";
    // Generous timeout for "request must arrive" assertions: avoids flakiness on slow CI
    // runners where the WebClient round-trip can easily exceed 100ms.
    private static final long REQUEST_PRESENT_TIMEOUT_MS = 2_000L;
    // Short timeout for "no request expected" assertions: the processor was already drained
    // synchronously, so a few hundred ms is enough to detect a leaked request.
    private static final long REQUEST_ABSENT_TIMEOUT_MS = 300L;

    // https://square.github.io/okhttp/#mockwebserver
    private static MockWebServer mockWebServer;
    @Autowired
    private WebhookEventProcessor webhookEventProcessor;
    @Autowired
    private WebhookEventProducer webhookEventProducer;
    @Autowired
    private CallbackEventRepository callbackEventRepository;
    @Autowired
    private ObjectMapper objectMapper;
    @Autowired
    private TransactionTemplate transactionTemplate;
    @Autowired
    private List<ScheduledTaskHolder> scheduledTaskHolders;

    @DynamicPropertySource
    static void callbackServerProperties(DynamicPropertyRegistry registry) {
        mockWebServer = new MockWebServer();
        try {
            mockWebServer.start();
            registry.add("webhook.callback-uri", () -> mockWebServer.url("/callback").toString());
            registry.add("webhook.api-key-header", () -> API_KEY_HEADER);
            registry.add("webhook.api-key-value", () -> API_KEY_VALUE);
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    @AfterAll
    static void tearDown() throws IOException {
        mockWebServer.shutdown();
    }

    @BeforeEach
    void cleanUp() throws InterruptedException {
        awaitStartupCallbackRound();

        // Ensures no leftover CallbackEvents from previous tests remain
        callbackEventRepository.deleteAll();

        // Reset the MockWebServer queue + drain any in-flight request that the startup
        // scheduler tick may have left behind. A fresh QueueDispatcher discards enqueued
        // but unconsumed responses from previous tests, so a test always starts with a
        // clean request/response queue.
        mockWebServer.setDispatcher(new QueueDispatcher());
        //noinspection StatementWithEmptyBody
        while (mockWebServer.takeRequest(0, TimeUnit.MILLISECONDS) != null) {
            // drain pending recorded requests
        }
    }

    @Test
    void testHighLevelCallback(CapturedOutput output) throws InterruptedException, IOException {
        // Note: This is in one single test as failing tests would influence other running tests
        // through the enqueued responses.
        mockWebServer.enqueue(new MockResponse().setResponseCode(200));
        this.webhookEventProducer.produceOfferStateChangeEvent(UUID.randomUUID(), CredentialOfferStatusType.ISSUED);

        // When triggered the callback event should be sent and received by our mock business server
        triggerCallBackProcess(1);
        var request = mockWebServer.takeRequest(REQUEST_PRESENT_TIMEOUT_MS, TimeUnit.MILLISECONDS);
        Assertions.assertThat(request).isNotNull();
        Assertions.assertThat(request.getMethod()).isEqualTo("POST");
        Assertions.assertThat(request.getHeader(API_KEY_HEADER)).isEqualTo(API_KEY_VALUE);
        var dto = objectMapper.readValue(request.getBody().readByteArray(), WebhookCallbackDto.class);
        Assertions.assertThat(dto.getEvent()).isEqualTo(CredentialStatusTypeDto.ISSUED.name());
        Assertions.assertThat(dto.getEventType()).isEqualTo(CallbackEventTypeDto.VC_STATUS_CHANGED);
        // When triggered again, should not send a callback again
        // We need to enqueue a possible successful response, if we should receive a request
        mockWebServer.enqueue(new MockResponse().setResponseCode(200));
        triggerCallBackProcess(0);
        request = mockWebServer.takeRequest(REQUEST_ABSENT_TIMEOUT_MS, TimeUnit.MILLISECONDS);
        Assertions.assertThat(request).isNull();
        consumeEnqueued(); // cleanup the mockWebServer

        // When multiple callbacks are there, should process all
        var num = 4;
        for (int i = 0; i < num; i++) {
            mockWebServer.enqueue(new MockResponse().setResponseCode(200));
            this.webhookEventProducer.produceOfferStateChangeEvent(UUID.randomUUID(), CredentialOfferStatusType.ISSUED);
        }
        this.webhookEventProcessor.triggerProcessCallback();
        for (int i = 0; i < num; i++) {
            // For each there should be a call to the webhook receiver
            request = mockWebServer.takeRequest(REQUEST_PRESENT_TIMEOUT_MS, TimeUnit.MILLISECONDS);
            Assertions.assertThat(request).isNotNull();
        }


        // When triggered again, should not send a callback again
        mockWebServer.enqueue(new MockResponse().setResponseCode(200));
        this.webhookEventProcessor.triggerProcessCallback();
        request = mockWebServer.takeRequest(REQUEST_ABSENT_TIMEOUT_MS, TimeUnit.MILLISECONDS);
        Assertions.assertThat(request).isNull();
        consumeEnqueued(); // cleanup the mockWebServer

        // If the server has an error we want to try again until success
        mockWebServer.enqueue(new MockResponse().setResponseCode(500));
        mockWebServer.enqueue(new MockResponse().setResponseCode(200));
        this.webhookEventProducer.produceOfferStateChangeEvent(UUID.randomUUID(), CredentialOfferStatusType.ISSUED);
        triggerCallBackProcess(1); // We received a message, but responded with 500
        triggerCallBackProcess(1); // We received a message, now responded with 200
        // test if error is logged
        assertThat(output.getAll()).contains("500 Internal Server Error from POST http://localhost:");
    }

    /**
     * A round ends at the first event whose delivery fails on the connection level, so later events do not overtake
     * it. The receiver drops the connection for the second of three events. Expected: the first event was deleted in
     * its own committed transaction, the second stays pending and the third is not sent in this round. Once the
     * receiver accepts again, the next round delivers the remaining events in their original order.
     */
    @Test
    void givenReceiverDropsConnection_whenProcessingCallbacks_thenRoundEndsAndEarlierEventsStayDelivered() {
        var first = UUID.randomUUID();
        var failing = UUID.randomUUID();
        var third = UUID.randomUUID();
        List<String> receivedBodies = new CopyOnWriteArrayList<>();
        mockWebServer.setDispatcher(new Dispatcher() {
            @Override
            public MockResponse dispatch(RecordedRequest request) {
                var body = request.getBody().readUtf8();
                receivedBodies.add(body);
                if (body.contains(failing.toString())) {
                    return new MockResponse().setSocketPolicy(SocketPolicy.DISCONNECT_AFTER_REQUEST);
                }
                return new MockResponse().setResponseCode(200);
            }
        });
        for (var subjectId : List.of(first, failing, third)) {
            webhookEventProducer.produceOfferStateChangeEvent(subjectId, CredentialOfferStatusType.ISSUED);
        }

        webhookEventProcessor.triggerProcessCallback();

        Assertions.assertThat(receivedBodies).isNotEmpty().noneMatch(body -> body.contains(third.toString()));
        Assertions.assertThat(receivedBodies.getFirst()).contains(first.toString());
        Assertions.assertThat(pendingSubjectIds()).containsExactly(failing, third);

        // The receiver accepts again: the next round sends the remaining events, oldest first
        receivedBodies.clear();
        mockWebServer.setDispatcher(new Dispatcher() {
            @Override
            public MockResponse dispatch(RecordedRequest request) {
                receivedBodies.add(request.getBody().readUtf8());
                return new MockResponse().setResponseCode(200);
            }
        });

        webhookEventProcessor.triggerProcessCallback();

        Assertions.assertThat(receivedBodies).hasSize(2);
        Assertions.assertThat(receivedBodies.get(0)).contains(failing.toString());
        Assertions.assertThat(receivedBodies.get(1)).contains(third.toString());
        Assertions.assertThat(pendingSubjectIds()).isEmpty();
    }

    /**
     * An event locked by another transaction, e.g. another instance currently sending it, must neither be sent a
     * second time nor be overtaken by later events. Expected: while the lock is held, the round ends without any
     * request. After the lock is released, the next round delivers the event.
     */
    @Test
    void givenEventLockedByOtherTransaction_whenProcessingCallbacks_thenNothingIsSentUntilLockIsReleased()
            throws InterruptedException {
        webhookEventProducer.produceOfferStateChangeEvent(UUID.randomUUID(), CredentialOfferStatusType.ISSUED);
        webhookEventProducer.produceOfferStateChangeEvent(UUID.randomUUID(), CredentialOfferStatusType.ISSUED);
        var oldestEventId = callbackEventRepository.findAllIdsOrderByTimestamp().getFirst();
        mockWebServer.enqueue(new MockResponse().setResponseCode(200));
        mockWebServer.enqueue(new MockResponse().setResponseCode(200));

        transactionTemplate.executeWithoutResult(status -> {
            Assertions.assertThat(callbackEventRepository.findByIdForUpdateSkipLocked(oldestEventId)).isPresent();
            // Each event is processed in a new transaction on another connection, so the lock above is foreign to it
            webhookEventProcessor.triggerProcessCallback();
        });
        Assertions.assertThat(mockWebServer.takeRequest(REQUEST_ABSENT_TIMEOUT_MS, TimeUnit.MILLISECONDS)).isNull();
        Assertions.assertThat(callbackEventRepository.count()).isEqualTo(2);

        triggerCallBackProcess(2);
        Assertions.assertThat(callbackEventRepository.count()).isZero();
    }

    private List<UUID> pendingSubjectIds() {
        return callbackEventRepository.findAllIdsOrderByTimestamp().stream()
                .map(id -> callbackEventRepository.findById(id).orElseThrow().getSubjectId())
                .toList();
    }

    /**
     * Cleanup helper, preventing the need to restart the server to clear queue
     */
    private void consumeEnqueued() throws InterruptedException {
        this.webhookEventProducer.produceOfferStateChangeEvent(UUID.randomUUID(), CredentialOfferStatusType.ISSUED);
        triggerCallBackProcess(1);
        var request = mockWebServer.takeRequest(REQUEST_PRESENT_TIMEOUT_MS, TimeUnit.MILLISECONDS);
        Assertions.assertThat(request).isNotNull();

    }

    /**
     * Waits until the run of the scheduled processor at context start (initialDelay = 0) has finished. A delayed
     * startup run would otherwise pick up the events of a test while the test processes them itself.
     */
    private void awaitStartupCallbackRound() {
        var callbackTask = scheduledTaskHolders.stream()
                .flatMap(holder -> holder.getScheduledTasks().stream())
                .map(ScheduledTask::getTask)
                .filter(task -> task.toString().endsWith("WebhookEventProcessor.triggerProcessCallback"))
                .findFirst()
                .orElseThrow();
        org.awaitility.Awaitility.await()
                .atMost(Duration.ofSeconds(10))
                .pollInterval(Duration.ofMillis(25))
                .until(() -> {
                    var status = callbackTask.getLastExecutionOutcome().status();
                    return status == TaskExecutionOutcome.Status.SUCCESS
                            || status == TaskExecutionOutcome.Status.ERROR;
                });
    }

    private void triggerCallBackProcess(int numExpectedCallbacks) {
        var oldRequestCount = mockWebServer.getRequestCount();
        this.webhookEventProcessor.triggerProcessCallback();
        // MockWebServer increments its request count from the server thread, so the value
        // can lag a few ms behind the WebClient .block() return. Poll briefly to absorb
        // that lag and to detect any unexpected extra request.
        org.awaitility.Awaitility.await()
                .atMost(java.time.Duration.ofSeconds(2))
                .pollInterval(java.time.Duration.ofMillis(25))
                .untilAsserted(() -> Assertions.assertThat(mockWebServer.getRequestCount() - oldRequestCount)
                        .isEqualTo(numExpectedCallbacks));
    }

    @AfterEach
    void reset() throws Exception {
        LogManager.getLogManager().readConfiguration();
    }
}