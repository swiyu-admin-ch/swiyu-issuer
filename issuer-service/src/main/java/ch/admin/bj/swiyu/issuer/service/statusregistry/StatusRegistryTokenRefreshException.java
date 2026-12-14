package ch.admin.bj.swiyu.issuer.service.statusregistry;

/**
 * Thrown when no new access token for the Status Registry API could be obtained, either because the refresh failed or
 * because no other request or instance stored a new token within the configured wait timeout.
 */
public class StatusRegistryTokenRefreshException extends RuntimeException {

    public StatusRegistryTokenRefreshException(String message) {
        super(message);
    }

    public StatusRegistryTokenRefreshException(String message, Throwable cause) {
        super(message, cause);
    }
}
