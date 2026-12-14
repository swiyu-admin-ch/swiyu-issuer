package ch.admin.bj.swiyu.issuer.service.statusregistry;

import ch.admin.bj.swiyu.core.status.registry.client.invoker.ApiClient;
import ch.admin.bj.swiyu.issuer.common.config.SwiyuProperties;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.reactive.function.client.WebClientResponseException;
import reactor.core.publisher.Mono;

import java.net.MalformedURLException;
import java.net.URI;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class StatusRegistryConfigTest {

    private static final String REGISTRY_URL = "https://status-registry.example.com/api/v2/status";

    private final List<String> sentAuthorizations = new CopyOnWriteArrayList<>();
    private StatusRegistryTokenService tokenService;
    private SwiyuProperties swiyuProperties;

    @BeforeEach
    void setUp() throws MalformedURLException {
        tokenService = mock(StatusRegistryTokenService.class);
        swiyuProperties = mock(SwiyuProperties.class);
        var registryProperties = mock(SwiyuProperties.RegistryProperties.class);
        when(swiyuProperties.statusRegistry()).thenReturn(registryProperties);
        when(registryProperties.apiUrl()).thenReturn(URI.create("https://status-registry.example.com").toURL());
        when(tokenService.getAccessToken()).thenReturn("expired-access");
    }

    @Test
    void statusRegistryApiClient_whenAccessTokenIsRejected_thenRetriesWithTokenRefreshedForRejectedOne() {
        when(tokenService.refreshAccessToken("expired-access")).thenReturn("fresh-access");
        var apiClient = apiClientAcceptingOnly("Bearer fresh-access");

        var response = apiClient.getWebClient().get().uri(REGISTRY_URL).retrieve().toBodilessEntity().block();

        assertThat(response).isNotNull();
        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(sentAuthorizations).containsExactly("Bearer expired-access", "Bearer fresh-access");
        verify(tokenService).refreshAccessToken("expired-access");
    }

    @Test
    void statusRegistryApiClient_whenRefreshedTokenIsRejectedToo_thenReturnsUnauthorizedWithoutFurtherRefresh() {
        when(tokenService.refreshAccessToken("expired-access")).thenReturn("fresh-access");
        var apiClient = apiClientAcceptingOnly("Bearer other-access");
        var request = apiClient.getWebClient().get().uri(REGISTRY_URL).retrieve().toBodilessEntity();

        assertThatThrownBy(request::block).isInstanceOf(WebClientResponseException.Unauthorized.class);
        assertThat(sentAuthorizations).containsExactly("Bearer expired-access", "Bearer fresh-access");
        verify(tokenService).refreshAccessToken(anyString());
    }

    @Test
    void statusRegistryApiClient_whenAccessTokenIsAccepted_thenDoesNotRefresh() {
        var apiClient = apiClientAcceptingOnly("Bearer expired-access");

        apiClient.getWebClient().get().uri(REGISTRY_URL).retrieve().toBodilessEntity().block();

        assertThat(sentAuthorizations).containsExactly("Bearer expired-access");
        verify(tokenService, never()).refreshAccessToken(anyString());
    }

    private ApiClient apiClientAcceptingOnly(String acceptedAuthorization) {
        var webClient = WebClient.builder()
                .exchangeFunction(request -> {
                    var authorization = request.headers().getFirst(HttpHeaders.AUTHORIZATION);
                    sentAuthorizations.add(authorization);
                    var status = acceptedAuthorization.equals(authorization) ? HttpStatus.OK : HttpStatus.UNAUTHORIZED;
                    return Mono.just(ClientResponse.create(status).build());
                })
                .build();
        return new StatusRegistryConfig(swiyuProperties, webClient).statusRegistryApiClient(tokenService);
    }
}
