package ch.admin.bj.swiyu.issuer.infrastructure.security;

import ch.admin.bj.swiyu.issuer.common.exception.ConfigurationException;
import ch.admin.bj.swiyu.issuer.domain.oauth.DPoPCache;
import ch.admin.bj.swiyu.issuer.domain.oauth.DPoPCacheEntryRepository;
import ch.admin.bj.swiyu.issuer.infrastructure.config.ManagementEndpointSecurityProperties;
import ch.admin.bj.swiyu.issuer.infrastructure.config.MonitoringEndpointSecurityProperties;
import com.nimbusds.jose.proc.DefaultJOSEObjectTypeVerifier;
import io.micrometer.common.util.StringUtils;
import lombok.RequiredArgsConstructor;
import org.springframework.boot.security.oauth2.server.resource.autoconfigure.OAuth2ResourceServerProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.resource.OAuth2ResourceServerConfigurer;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.DPoPProofContext;
import org.springframework.security.oauth2.jwt.DPoPProofJwtDecoderFactory;
import org.springframework.security.oauth2.jwt.DPoPProofReplayValidator;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.web.SecurityFilterChain;

import java.util.List;
import java.util.function.Function;

@Configuration
@EnableWebSecurity
@EnableMethodSecurity
@RequiredArgsConstructor
public class WebSecurityConfig {
    private static final String RESOURCE_SERVER_CONFIGURATION_HINT = "Configure an OAuth2 resource server with "
            + "SPRING_SECURITY_OAUTH2_RESOURCESERVER_JWT_ISSUERURI (or ..._JWKSETURI / ..._PUBLICKEYLOCATION) "
            + "or SPRING_SECURITY_OAUTH2_RESOURCESERVER_OPAQUETOKEN_INTROSPECTIONURI, ..._CLIENTID and ..._CLIENTSECRET, "
            + "or set %s=false to disable OAuth2 for these endpoints.";
    private final OAuth2ResourceServerProperties oAuth2ResourceServerProperties;
    private final ManagementEndpointSecurityProperties managementEndpointSecurityProperties;
    private final MonitoringEndpointSecurityProperties monitoringEndpointSecurityProperties;
    private final DPoPCacheEntryRepository dPoPCacheEntryRepository;

    private static HttpSecurity allowAccessTo(HttpSecurity http, String... paths) {
        return http
                // Apply security settings to API endpoints, Swagger UI, API documentation and actuator endpoints
                .securityMatchers(matchers -> matchers.requestMatchers(paths))
                // Disable CSRF protection since this is a stateless API (no browser sessions)
                .csrf(AbstractHttpConfigurer::disable)
                // Define authorization rules for different endpoints
                .authorizeHttpRequests(authorize -> authorize
                        // Allow public access to all endpoints as auth is handled via filter
                        .anyRequest().permitAll());
    }

    private static void requireAuthorization(HttpSecurity http, String... paths) {
        http.securityMatchers(matchers -> matchers.requestMatchers(paths)).csrf(AbstractHttpConfigurer::disable).authorizeHttpRequests(authorize -> authorize.anyRequest().authenticated());
    }

    @Bean
    @Order(98)
    public SecurityFilterChain publicSecurityFilterChain(HttpSecurity http) throws Exception {
        return allowAccessTo(http, "/oid4vci/**", "/swagger-ui/**", "/v3/api-docs/**").build();
    }

    @Bean
    @Order(99)
    public SecurityFilterChain monitioringSecurityFilterChain(HttpSecurity http) throws Exception {
        if (!monitoringEndpointSecurityProperties.isOauthResourceServerEnabled()) {
            // OAuth Disabled -> Public Monitoring endpoints
            return allowAccessTo(http, "/actuator/**").build();
        }
        requireAuthorization(http, "/actuator/**");
        boolean dpopResourceServerEnabled = monitoringEndpointSecurityProperties.isDpopResourceServerEnabled();
        addOAuthAuthorization(http, dpopResourceServerEnabled, "/actuator/**", "MONITORING_OAUTH_RESOURCE_SERVER_ENABLED");
        return http.build();
    }

    @Bean
    @Order(100)
    public SecurityFilterChain managmentSecurityFilterChain(HttpSecurity http) {
        if (!managementEndpointSecurityProperties.isOauthResourceServerEnabled()) {
            return allowAccessTo(http, "/management/**").build();
        }
        requireAuthorization(http, "/management/**");

        if (managementEndpointSecurityProperties.isOauthResourceServerEnabled()) {
            boolean dpopResourceServerEnabled = managementEndpointSecurityProperties.isDpopResourceServerEnabled();
            addOAuthAuthorization(http, dpopResourceServerEnabled, "/management/**", "OAUTH_RESOURCE_SERVER_ENABLED");
        }
        return http.build();
    }

    /**
     * @return true if one of the means to get the public JWK has been set in the application properties
     */
    public boolean hasOAuthJwtProperty() {
        var jwtProperties = oAuth2ResourceServerProperties.getJwt();
        return StringUtils.isNotEmpty(jwtProperties.getIssuerUri()) || StringUtils.isNotEmpty(jwtProperties.getJwkSetUri()) || jwtProperties.getPublicKeyLocation() != null;
    }

    /**
     * @return true if all the necessary settings have been provided to use opaque OAuth2.0 tokens
     */
    public boolean hasOAuthOpaqueTokenProperty() {
        var opaqueProperties = oAuth2ResourceServerProperties.getOpaquetoken();
        return StringUtils.isNotEmpty(opaqueProperties.getIntrospectionUri()) && StringUtils.isNotEmpty(opaqueProperties.getClientId()) && StringUtils.isNotEmpty(opaqueProperties.getClientSecret());
    }

    private void addOptionalDPoP(boolean dpopEnabled, OAuth2ResourceServerConfigurer<HttpSecurity> oauth2) {
        if (dpopEnabled) {
            DPoPProofReplayValidator dPoPProofReplayValidator = new DPoPProofReplayValidator(new DPoPCache(dPoPCacheEntryRepository));
            var dPoPProofJwtDecoderFactory = new DPoPProofJwtDecoderFactory();
            dPoPProofJwtDecoderFactory.setJwtValidatorFactory(DPoPProofJwtDecoderFactory.createDefaultJwtValidatorFactory(List.of(dPoPProofReplayValidator)));
            oauth2.dPoP(dpop -> dpop.dPoPProofVerifierFactory(dPoPProofJwtDecoderFactory));
        }
    }


    private void addOAuthAuthorization(HttpSecurity http, boolean dpopResourceServerEnabled,
                                       String endpoints, String enabledEnvironmentVariable) {
        if (hasOAuthJwtProperty()) {
            http.oauth2ResourceServer(oauth2 -> {
                oauth2.jwt(Customizer.withDefaults());
                addOptionalDPoP(dpopResourceServerEnabled, oauth2);
            });
        } else if (hasOAuthOpaqueTokenProperty()) {
            http.oauth2ResourceServer(oauth2 -> {
                oauth2.opaqueToken(Customizer.withDefaults());
                addOptionalDPoP(dpopResourceServerEnabled, oauth2);
            });
        } else {
            throw new ConfigurationException(
                    "OAuth2 resource server is enabled for %s but no resource server configuration was found. %s"
                            .formatted(endpoints, RESOURCE_SERVER_CONFIGURATION_HINT.formatted(enabledEnvironmentVariable)));
        }
    }
}
