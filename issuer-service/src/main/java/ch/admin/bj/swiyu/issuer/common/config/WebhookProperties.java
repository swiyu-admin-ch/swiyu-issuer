package ch.admin.bj.swiyu.issuer.common.config;

import ch.admin.bj.swiyu.issuer.common.exception.ConfigurationException;
import jakarta.annotation.Nullable;
import jakarta.annotation.PostConstruct;
import lombok.Getter;
import lombok.Setter;
import lombok.extern.slf4j.Slf4j;
import org.jspecify.annotations.NonNull;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.util.StringUtils;

/**
 * Configuration of the webhook callback delivery.
 * <p>
 * Authorization of the outbound callbacks is configured under {@code webhook.auth}. Supported modes:
 * <ul>
 *   <li>{@link AuthType#NONE} - no authorization header is sent</li>
 *   <li>{@link AuthType#BASIC} - a static API key header is sent (legacy behaviour)</li>
 *   <li>{@link AuthType#OAUTH2} - a client_credentials access token is obtained and sent as
 *       {@code Authorization: Bearer ...}. The OAuth2 client itself is configured by the standard
 *       Spring Boot properties {@code spring.security.oauth2.client.registration.<id>.*} and
 *       {@code spring.security.oauth2.client.provider.<id>.*}</li>
 * </ul>
 */
@Slf4j
@Getter
@Setter
@ConfigurationProperties("webhook")
public class WebhookProperties {
    private static final String DEFAULT_OAUTH2_REGISTRATION_ID = "webhook";

    @Nullable
    private String callbackUri;

    /**
     * @deprecated use {@link Auth#getBasic()} ({@code webhook.auth.basic.header/value}) instead.
     * Kept for backwards compatible YAML based configuration.
     */
    @Deprecated
    @Nullable
    private String apiKeyHeader;

    /**
     * @deprecated use {@link Auth#getBasic()} ({@code webhook.auth.basic.header/value}) instead.
     * Kept for backwards compatible YAML based configuration.
     */
    @Deprecated
    @Nullable
    private String apiKeyValue;

    private Auth auth = new Auth();

    /**
     * Resolves the authorization configuration: applies the backwards compatible legacy API key
     * properties and infers the mode if it has not been configured explicitly.
     */
    @PostConstruct
    public void initAuth() {
        validateBasicConfiguration();
        validateOAuthConfiguration();
    }

    /**
     * Validate OAuth Configuration if needed.
     */
    private void validateOAuthConfiguration() {
        if (!StringUtils.hasText(auth.getOauth2().getRegistrationId())) {
            auth.getOauth2().setRegistrationId(DEFAULT_OAUTH2_REGISTRATION_ID);
        }

        if (auth.getType() == AuthType.OAUTH2 && !StringUtils.hasText(auth.getOauth2().getRegistrationId())) {
            throw new ConfigurationException(
                    "webhook.auth.type is OAUTH2 but webhook.auth.oauth2.registration-id is not set.");
        }
    }

    /**
     * Validates the configuration if basic API security is used.
     * Handles the legacy situation if AuthType is not set but Basic auth was used.
     */
    private void validateBasicConfiguration() {
        var basic = auth.getBasic();
        if (!StringUtils.hasText(basic.getHeader()) && StringUtils.hasText(apiKeyHeader)) {
            basic.setHeader(apiKeyHeader);
            basic.setValue(apiKeyValue);
            log.warn("The properties webhook.api-key-header/webhook.api-key-value are deprecated. "
                    + "Use webhook.auth.basic.header/webhook.auth.basic.value instead.");
        }

        if (auth.getType() == null) {
            auth.setType(StringUtils.hasText(basic.getHeader()) ? AuthType.BASIC : AuthType.NONE);
            if (auth.getType() == AuthType.BASIC) {
                log.warn("webhook.auth.type is not set. Inferring BASIC from the configured API key header.");
            }
        }

        if (auth.getType() == AuthType.BASIC
                && (!StringUtils.hasText(basic.getHeader()) || !StringUtils.hasText(basic.getValue()))) {
            throw new ConfigurationException(
                    "webhook.auth.type is BASIC but webhook.auth.basic.header and webhook.auth.basic.value are not both set.");
        }

    }

    public enum AuthType {
        NONE, BASIC, OAUTH2
    }

    @Getter
    @Setter
    public static class Auth {
        /**
         * Authorization mode used for outbound webhook callbacks. May be left empty for backwards
         * compatible inference: if an API key header is configured BASIC is used, otherwise NONE.
         */
        @Nullable
        private AuthType type;

        private Basic basic = new Basic();

        private OAuth2 oauth2 = new OAuth2();
    }

    @Getter
    @Setter
    public static class Basic {
        /**
         * Name of the HTTP header carrying the static API key.
         */
        @Nullable
        private String header;

        /**
         * Value of the static API key.
         */
        @Nullable
        private String value;
    }

    @Getter
    @Setter
    public static class OAuth2 {
        /**
         * Id of the Spring OAuth2 client registration used to obtain the access token.
         */
        @Nullable
        private String registrationId;
    }
}
