package ch.admin.bj.swiyu.issuer.service.webhook;

/**
 * Thrown when the credentials for an outgoing webhook callback request cannot be obtained,
 * e.g. because the OAuth2 token endpoint is unavailable or rejected the client.
 * <p>
 * The pending callback event is kept and retried on the next scheduled run.
 */
public class WebhookAuthenticationException extends RuntimeException {

    public WebhookAuthenticationException(String message) {
        super(message);
    }

    public WebhookAuthenticationException(String message, Throwable cause) {
        super(message, cause);
    }
}
