package ch.admin.bj.swiyu.issuer.infrastructure.security;

import ch.admin.bj.swiyu.issuer.domain.oauth.DPoPCacheEntryRepository;
import ch.admin.bj.swiyu.issuer.infrastructure.config.ManagementEndpointSecurityProperties;
import ch.admin.bj.swiyu.issuer.infrastructure.config.MonitoringBasicAuthProperties;
import ch.admin.bj.swiyu.issuer.infrastructure.config.MonitoringEndpointSecurityProperties;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@WebMvcTest(useDefaultFilters = false)
@Import({WebSecurityConfig.class, MonitoringSecurityConfig.class})
@EnableConfigurationProperties({
        ManagementEndpointSecurityProperties.class,
        MonitoringEndpointSecurityProperties.class,
        MonitoringBasicAuthProperties.class
})
@TestPropertySource(properties = {
        "application.security.monitoring.basic-auth.enabled=true",
        "application.security.monitoring.basic-auth.username=prometheus-user",
        "application.security.monitoring.basic-auth.password=correct-prometheus-password"
})
class MonitoringSecurityConfigTest {

    private static final String PROMETHEUS_ENDPOINT = "/actuator/prometheus";
    private static final String HEALTH_ENDPOINT = "/actuator/health";
    private static final String VALID_MONITORING_USERNAME = "prometheus-user";
    private static final String VALID_MONITORING_PASSWORD = "correct-prometheus-password";
    private static final String INVALID_MONITORING_USERNAME = "unknown-prometheus-user";
    private static final String INVALID_MONITORING_PASSWORD = "wrong-prometheus-password";

    @Autowired
    private MockMvc mvc;

    @MockitoBean
    private DPoPCacheEntryRepository dPoPCacheEntryRepository;

    private static String basicAuth(String username, String password) {
        final String credentials = "%s:%s".formatted(username, password);
        return "Basic " + Base64.getEncoder().encodeToString(credentials.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void prometheus_whenBasicAuthMissing_thenUnauthorized() throws Exception {
        mvc.perform(get(PROMETHEUS_ENDPOINT))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void prometheus_whenBasicAuthInvalid_thenUnauthorized() throws Exception {
        mvc.perform(get(PROMETHEUS_ENDPOINT)
                        .header("Authorization", basicAuth(INVALID_MONITORING_USERNAME, INVALID_MONITORING_PASSWORD)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void prometheus_whenBasicAuthValid_thenRequestPassesAuthorization() throws Exception {
        mvc.perform(get(PROMETHEUS_ENDPOINT)
                        .header("Authorization", basicAuth(VALID_MONITORING_USERNAME, VALID_MONITORING_PASSWORD)))
                // The prometheus endpoint is disabled in this test, so 404 is returned.
                // That still means the request got past authorization.
                .andExpect(status().isNotFound());
    }

    @Test
    void health_whenPrometheusBasicAuthEnabled_thenRequestPassesAuthorization() throws Exception {
        mvc.perform(get(HEALTH_ENDPOINT))
                .andExpect(status().isNotFound());
    }
}
