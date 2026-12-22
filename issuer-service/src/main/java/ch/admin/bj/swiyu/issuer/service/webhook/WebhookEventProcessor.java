package ch.admin.bj.swiyu.issuer.service.webhook;

import ch.admin.bj.swiyu.issuer.common.config.WebhookProperties;
import ch.admin.bj.swiyu.issuer.domain.callback.CallbackEvent;
import ch.admin.bj.swiyu.issuer.domain.callback.CallbackEventRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import net.logstash.logback.util.StringUtils;
import org.springframework.dao.DataAccessException;
import org.springframework.http.MediaType;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.TransactionException;
import org.springframework.transaction.support.DefaultTransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.reactive.function.client.WebClientException;
import org.springframework.web.reactive.function.client.WebClientResponseException;

import java.util.UUID;

/**
 * Service responsible for processing and sending webhook callback events to external systems.
 * Runs periodically to send pending events via HTTP POST requests.
 * <p>
 * Each event is locked, sent and deleted in its own short transaction. No transaction is held across a whole batch,
 * so a crashed or frozen instance blocks at most the event it is currently sending, and only until PostgreSQL ends
 * its connection. Delivery is at-least-once: an event that was sent but whose deletion was not committed is sent
 * again, so receivers must handle duplicates.
 */
@Service
@Slf4j
public class WebhookEventProcessor {
    private final WebhookProperties webhookProperties;
    private final CallbackEventRepository callbackEventRepository;
    private final WebClient webClient;
    private final TransactionTemplate transactionTemplate;

    public WebhookEventProcessor(WebhookProperties webhookProperties,
                                 CallbackEventRepository callbackEventRepository,
                                 WebClient webClient,
                                 PlatformTransactionManager transactionManager) {
        this.webhookProperties = webhookProperties;
        this.callbackEventRepository = callbackEventRepository;
        this.webClient = webClient;
        // REQUIRES_NEW: every event is committed on its own, even if the caller already has a transaction open.
        this.transactionTemplate = new TransactionTemplate(transactionManager,
                new DefaultTransactionDefinition(TransactionDefinition.PROPAGATION_REQUIRES_NEW));
    }

    /**
     * Periodically sends the pending callback events to the configured callback URI, oldest first.
     * <p>
     * An event is deleted once the receiver has accepted it. Events the receiver answers with an error status stay
     * pending and are retried in the next round, to guarantee at-least-once delivery. The round ends early if the
     * receiver cannot be reached, so that later events do not overtake the failed one, or if another instance is
     * currently sending the next event.
     */
    @Scheduled(initialDelay = 0, fixedDelayString = "${webhook.callback-interval}")
    public void triggerProcessCallback() {
        if (StringUtils.isBlank(webhookProperties.getCallbackUri())) {
            // No Callback URI defined; We do not need to do callbacks
            return;
        }

        var eventIds = callbackEventRepository.findAllIdsOrderByTimestamp();
        if (!eventIds.isEmpty()) {
            log.debug("Processing {} pending callback event(s)", eventIds.size());
        }

        for (UUID eventId : eventIds) {
            if (!processCallbackEvent(eventId)) {
                return;
            }
        }
    }

    /**
     * Sends a single event in its own transaction.
     *
     * @return whether the round may continue with the next event
     */
    private boolean processCallbackEvent(UUID eventId) {
        DeliveryResult result;
        try {
            result = transactionTemplate.execute(status -> lockAndSend(eventId));
        } catch (DataAccessException | TransactionException e) {
            log.error("Database error while processing callback event {}, ending this round. "
                    + "The event will be retried in the next round", eventId, e);
            return false;
        }
        if (result == DeliveryResult.DELIVERED) {
            log.info("Successfully sent callback event {} to {}", eventId, webhookProperties.getCallbackUri());
        }
        return result != null && result.continuesRound;
    }

    private DeliveryResult lockAndSend(UUID eventId) {
        var event = callbackEventRepository.findByIdForUpdateSkipLocked(eventId);
        if (event.isEmpty()) {
            if (callbackEventRepository.existsById(eventId)) {
                log.debug("Callback event {} is being sent by another instance, ending this round", eventId);
                return DeliveryResult.LOCKED_BY_OTHER_INSTANCE;
            }
            // Sent and deleted by another instance since this round started
            return DeliveryResult.ALREADY_SENT;
        }

        var callbackUri = webhookProperties.getCallbackUri();
        try {
            send(event.get(), callbackUri);
        } catch (WebClientResponseException e) {
            // The receiver answered with an error status, which usually concerns this event only.
            // Note: we keep retrying ad-infinitum, as we have to guarantee an at-least-once delivery.
            log.error("Callback event {} to {} failed with message {}", eventId, callbackUri, e.getMessage());
            return DeliveryResult.REJECTED;
        } catch (WebClientException e) {
            // The receiver could not be reached (e.g. connection refused or timed out). The following events would
            // most likely fail the same way, and sending them now would let them overtake this one.
            log.error("Callback event {} to {} failed with message {}, ending this round",
                    eventId, callbackUri, e.getMessage());
            return DeliveryResult.UNREACHABLE;
        }

        callbackEventRepository.delete(event.get());
        return DeliveryResult.DELIVERED;
    }

    private void send(CallbackEvent event, String callbackUri) {
        var request = webClient.post()
                .uri(callbackUri);

        var authHeader = webhookProperties.getApiKeyHeader();
        if (!StringUtils.isBlank(authHeader)) {
            request = request.header(authHeader, webhookProperties.getApiKeyValue());
        }

        request
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(CallbackMapper.toWebhookCallbackDto(event))
                .retrieve()
                .toBodilessEntity()
                .block();
    }

    /**
     * Outcome of sending a single event and whether the current round continues with the next event.
     */
    @RequiredArgsConstructor
    private enum DeliveryResult {
        DELIVERED(true),
        ALREADY_SENT(true),
        REJECTED(true),
        UNREACHABLE(false),
        LOCKED_BY_OTHER_INSTANCE(false);

        private final boolean continuesRound;
    }
}
