package ch.admin.bj.swiyu.issuer.service.webhook;

import ch.admin.bj.swiyu.issuer.common.config.WebhookProperties;
import ch.admin.bj.swiyu.issuer.domain.callback.CallbackEvent;
import ch.admin.bj.swiyu.issuer.domain.callback.CallbackEventRepository;
import ch.admin.bj.swiyu.issuer.domain.callback.CallbackEventTrigger;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.CredentialOfferStatusType;
import ch.admin.bj.swiyu.issuer.dto.callback.CallbackErrorEventTypeDto;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.*;

/**
 * Test class for the {@link WebhookEventProducer}.
 */
class WebhookServiceTest {

    @Mock
    private WebhookProperties webhookProperties;
    @Mock
    private CallbackEventRepository callbackEventRepository;

    @InjectMocks
    private WebhookEventProducer webhookEventProducer;

    @BeforeEach
    void setUp() {
        MockitoAnnotations.openMocks(this);
        webhookEventProducer = new WebhookEventProducer(webhookProperties, callbackEventRepository);
        when(webhookProperties.getCallbackUri()).thenReturn("http://test/callback");
    }

    /**
     * This test verifies that the produceStateChangeEvent method saves a state change event
     */
    @Test
    void produceStateChangeEvent_savesEvent() {
        UUID id = UUID.randomUUID();
        webhookEventProducer.produceOfferStateChangeEvent(id, CredentialOfferStatusType.ISSUED);
        verify(callbackEventRepository).save(any(CallbackEvent.class));
    }

    /**
     * this test verifies that the produceErrorEvent method saves an error event
     */
    @Test
    void produceErrorEvent_savesEvent() {
        UUID id = UUID.randomUUID();
        webhookEventProducer.produceErrorEvent(id, CallbackErrorEventTypeDto.OAUTH_TOKEN_EXPIRED, "error", CallbackEventTrigger.CREDENTIAL_OFFER);

        ArgumentCaptor<CallbackEvent> captor = ArgumentCaptor.forClass(CallbackEvent.class);
        verify(callbackEventRepository).save(captor.capture());
        CallbackEvent saved = captor.getValue();
        assertNotNull(saved);
        assertEquals(id, saved.getSubjectId());
        assertEquals(CallbackErrorEventTypeDto.OAUTH_TOKEN_EXPIRED.name(), saved.getEvent());
        assertEquals(CallbackEventTrigger.CREDENTIAL_OFFER, saved.getEventTrigger());
        assertEquals("error", saved.getEventDescription());
    }
}
