package ch.admin.bj.swiyu.issuer.service.statusregistry;

import ch.admin.bj.swiyu.core.status.registry.client.api.StatusB2BApi;
import ch.admin.bj.swiyu.core.status.registry.client.api.StatusB2BV2Api;
import ch.admin.bj.swiyu.core.status.registry.client.invoker.ApiClient;
import ch.admin.bj.swiyu.issuer.common.config.SwiyuProperties;
import ch.admin.bj.swiyu.issuer.domain.ecosystem.TokenApi;
import lombok.AllArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatusCode;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.support.RestClientAdapter;
import org.springframework.web.reactive.function.client.ClientRequest;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.ExchangeFunction;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.service.invoker.HttpServiceProxyFactory;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import javax.sql.DataSource;

/**
 * Provides api clients for the swiyu ecosystem status registry to the
 * application.
 */
@Slf4j
@Configuration
@AllArgsConstructor
public class StatusRegistryConfig {
    private final SwiyuProperties swiyuProperties;
    private final WebClient webClient;

    @Bean
    @Profile("!test")
    public TokenApi statusRegistryTokenApi(RestClient.Builder builder) {
        RestClient restClient = builder
                .baseUrl(swiyuProperties.statusRegistry().tokenUrl().toExternalForm())
                .build();
        var adapter = RestClientAdapter.create(restClient);
        var factory = HttpServiceProxyFactory.builderFor(adapter).build();
        log.info("Initializing status registry token api for {}", swiyuProperties.statusRegistry().tokenUrl().toExternalForm());
        return factory.createClient(TokenApi.class);
    }

    @Bean
    @Profile("test")
    public TokenApi statusRegistryTokenApiForTest() {
        log.info("Initializing status registry token api for {}", swiyuProperties.statusRegistry().tokenUrl().toExternalForm());
        return new TokenApi() {
            @Override
            public TokenApi.TokenResponse getNewToken(String client_id, String client_secret, String grant_type) {
                return new TokenApi.TokenResponse("testAccessToken", "testRefreshToken");
            }

            @Override
            public TokenResponse getNewToken(String client_id, String client_secret, String refresh_token, String grant_type) {
                return new TokenApi.TokenResponse("testAccessToken", "testRefreshToken");
            }
        };
    }

    @Bean
    public ApiClient statusRegistryApiClient(StatusRegistryTokenService statusRegistryTokenService) {

        var reConfigured = webClient.mutate()
                .filter((request, next) ->
                        Mono.defer(() -> Mono.justOrEmpty(statusRegistryTokenService.getAccessToken()))
                                .flatMap(token -> next.exchange(withBearer(request, token))
                                        .flatMap(response -> {
                                            if (response.statusCode() == HttpStatusCode.valueOf(401)) {
                                                log.debug("Token expired - retrying after refresh");
                                                return retryWithRefreshedToken(request, next, response, token,
                                                        statusRegistryTokenService);
                                            }
                                            return Mono.just(response);
                                        }))
                )
                .build();

        var client = new ApiClient(reConfigured);
        client.setBasePath(swiyuProperties.statusRegistry().apiUrl().toExternalForm());
        return client;
    }

    /**
     * Limits concurrent status list uploads to half of the database connection pool, see
     * {@link StatusRegistryUploadLimiter}.
     */
    @Bean
    public StatusRegistryUploadLimiter statusRegistryUploadLimiter(DataSource dataSource) {
        var maxConcurrentUploads = StatusRegistryUploadLimiter.halfOfConnectionPool(dataSource);
        log.info("Allowing at most {} concurrent status list uploads to the status registry", maxConcurrentUploads);
        return new StatusRegistryUploadLimiter(maxConcurrentUploads,
                swiyuProperties.statusRegistry().uploadSlotWaitTimeout());
    }

    @Bean
    public StatusB2BApi statusBusinessApi(ApiClient statusRegistryApiClient) {
        return new StatusB2BApi(statusRegistryApiClient);
    }

    @Bean
    public StatusB2BV2Api statusBusinessV2Api(ApiClient statusRegistryApiClient) {
        return new StatusB2BV2Api(statusRegistryApiClient);
    }

    /**
     * Retries a request rejected with {@code 401} with a token that replaces the rejected one. The refresh may wait for
     * another request or instance, so it runs on a thread that is allowed to block.
     */
    private Mono<ClientResponse> retryWithRefreshedToken(ClientRequest request, ExchangeFunction next,
                                                         ClientResponse rejectedResponse, String rejectedToken,
                                                         StatusRegistryTokenService statusRegistryTokenService) {
        return rejectedResponse.releaseBody()
                .then(Mono.fromCallable(() -> statusRegistryTokenService.refreshAccessToken(rejectedToken))
                        .subscribeOn(Schedulers.boundedElastic()))
                .flatMap(newToken -> next.exchange(withBearer(request, newToken)));
    }

    private ClientRequest withBearer(ClientRequest request, String token) {
        return ClientRequest.from(request)
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .build();
    }
}