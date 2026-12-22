package ch.admin.bj.swiyu.issuer.service;

import ch.admin.bj.swiyu.issuer.PostgreSQLContainerInitializer;
import ch.admin.bj.swiyu.issuer.common.lock.GlobalLocksType;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.StatusList;
import ch.admin.bj.swiyu.issuer.domain.ecosystem.TokenApi;
import ch.admin.bj.swiyu.issuer.domain.ecosystem.TokenSet;
import ch.admin.bj.swiyu.issuer.domain.ecosystem.TokenSetRepository;
import ch.admin.bj.swiyu.issuer.service.statusregistry.StatusRegistryClient;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.invocation.InvocationOnMock;
import org.mockserver.client.MockServerClient;
import org.mockserver.model.HttpRequest;
import org.mockserver.model.HttpResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.mockserver.MockServerContainer;
import org.testcontainers.utility.DockerImageName;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static ch.admin.bj.swiyu.issuer.domain.ecosystem.EcosystemApiType.STATUS_REGISTRY;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mockingDetails;
import static org.mockito.Mockito.reset;

/**
 * Integration tests for the status registry token refresh when several uploads are rejected with {@code 401} at the
 * same time, for example because the access token expired under load.
 *
 * <p>The tests use the real status registry web client (including its 401 retry filter), the real
 * {@code StatusRegistryTokenService} and the ShedLock table in PostgreSQL. The status registry is emulated with
 * MockServer: it rejects the expired access token with {@code 401} and accepts the refreshed one. The token endpoint is
 * a spy on the test token api, slowed down so that the refresh lock is held while the other uploads are rejected.</p>
 *
 * <p>Expected result: every upload succeeds. Uploads that do not get the refresh lock wait for the new token instead of
 * failing, and the token endpoint is called at most once for all of them.</p>
 */
@SpringBootTest
@Testcontainers
@ActiveProfiles("test")
@ContextConfiguration(initializers = PostgreSQLContainerInitializer.class)
@DirtiesContext
class StatusRegistryTokenRefreshIT {

    private static final String EXPIRED_ACCESS_TOKEN = "expired-access-token";
    /**
     * Access token returned by the token api of the test profile, also used by other test contexts sharing the database.
     */
    private static final String FRESH_ACCESS_TOKEN = "testAccessToken";
    private static final String TOKEN_REFRESH_LOCK = GlobalLocksType.STATUS_REGISTRY_TOKEN_MANAGER_TOKEN_REFRESH.getLockId();
    private static final String OTHER_INSTANCE = "other-issuer-instance";
    private static final String UPLOAD_PATH = "/api/v2/status/business-entities/.*/status-list-entries/.*";
    private static final int CONCURRENT_UPLOADS = 12;
    private static final long TOKEN_ENDPOINT_DELAY_MILLIS = 1000;

    @Container
    static MockServerContainer mockServerContainer = new MockServerContainer(
            DockerImageName.parse("mockserver/mockserver:9.4.0"));

    static MockServerClient mockServerClient;

    @Autowired
    private StatusRegistryClient statusRegistryClient;

    @Autowired
    private TokenSetRepository tokenSetRepository;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @MockitoSpyBean
    private TokenApi statusRegistryTokenApi;

    private ExecutorService executor;

    @DynamicPropertySource
    static void statusRegistryProperties(DynamicPropertyRegistry registry) {
        mockServerClient = new MockServerClient(mockServerContainer.getHost(), mockServerContainer.getServerPort());
        registry.add("swiyu.status-registry.api-url", mockServerContainer::getEndpoint);
    }

    @BeforeEach
    void setUp() {
        executor = Executors.newFixedThreadPool(CONCURRENT_UPLOADS);
        reset(statusRegistryTokenApi);
        mockServerClient.reset();
        releaseLockOfOtherInstance();

        mockServerClient
                .when(HttpRequest.request()
                        .withMethod("PUT")
                        .withPath(UPLOAD_PATH)
                        .withHeader("Authorization", "Bearer " + EXPIRED_ACCESS_TOKEN))
                .respond(HttpResponse.response().withStatusCode(401));
        mockServerClient
                .when(HttpRequest.request()
                        .withMethod("PUT")
                        .withPath(UPLOAD_PATH)
                        .withHeader("Authorization", "Bearer " + FRESH_ACCESS_TOKEN))
                .respond(HttpResponse.response().withStatusCode(200));

        storeAccessToken(EXPIRED_ACCESS_TOKEN);
    }

    @AfterEach
    void tearDown() {
        executor.shutdownNow();
        releaseLockOfOtherInstance();
    }

    /**
     * All uploads are rejected with {@code 401} while one of them refreshes the token. The refresh takes a second, so the
     * other uploads try to refresh while the lock is held. They must wait for the new token and retry with it, and the
     * token endpoint must be called only once.
     */
    @Test
    void givenExpiredAccessToken_whenConcurrentUploadsAreRejected_thenAllUploadsSucceedWithOneRefresh() throws Exception {
        doAnswer(this::slowFreshTokenResponse).when(statusRegistryTokenApi).getNewToken(any(), any(), any());
        doAnswer(this::slowFreshTokenResponse).when(statusRegistryTokenApi).getNewToken(any(), any(), any(), any());

        var failures = uploadConcurrently();

        assertThat(failures).isEmpty();
        assertThat(tokenEndpointCalls()).isEqualTo(1);
        assertThat(storedAccessToken()).isEqualTo(FRESH_ACCESS_TOKEN);
    }

    /**
     * Another instance holds the refresh lock and stores a new token after a short while. The rejected uploads must
     * wait for that token and reuse it without calling the token endpoint themselves.
     */
    @Test
    void givenRefreshLockHeldByOtherInstance_whenUploadsAreRejected_thenStoredTokenOfOtherInstanceIsReused() throws Exception {
        holdLockAsOtherInstance();
        var otherInstance = Executors.newSingleThreadScheduledExecutor();
        try {
            otherInstance.schedule(() -> storeAccessToken(FRESH_ACCESS_TOKEN), 1, TimeUnit.SECONDS);

            var failures = uploadConcurrently();

            assertThat(failures).isEmpty();
            assertThat(tokenEndpointCalls()).isZero();
        } finally {
            otherInstance.shutdownNow();
        }
    }

    private List<Throwable> uploadConcurrently() throws InterruptedException {
        var start = new CountDownLatch(1);
        var uploads = new ArrayList<Future<?>>();
        for (int i = 0; i < CONCURRENT_UPLOADS; i++) {
            var statusList = StatusList.builder()
                    .id(UUID.randomUUID())
                    .uri("https://status-reg.trust-infra.swiyu.admin.ch/api/v1/statuslist/%s.jwt".formatted(UUID.randomUUID()))
                    .build();
            uploads.add(executor.submit(() -> {
                start.await();
                statusRegistryClient.updateStatusListEntry(statusList, "status-list-jwt");
                return null;
            }));
        }
        start.countDown();

        var failures = Collections.synchronizedList(new ArrayList<Throwable>());
        for (var upload : uploads) {
            try {
                upload.get(60, TimeUnit.SECONDS);
            } catch (Exception e) {
                failures.add(e);
            }
        }
        return failures;
    }

    private TokenApi.TokenResponse slowFreshTokenResponse(InvocationOnMock invocation) throws InterruptedException {
        Thread.sleep(TOKEN_ENDPOINT_DELAY_MILLIS);
        return new TokenApi.TokenResponse(FRESH_ACCESS_TOKEN, "fresh-refresh-token");
    }

    private long tokenEndpointCalls() {
        return mockingDetails(statusRegistryTokenApi).getInvocations().stream()
                .filter(invocation -> invocation.getMethod().getName().equals("getNewToken"))
                .count();
    }

    private void storeAccessToken(String accessToken) {
        var tokenSet = tokenSetRepository.findById(STATUS_REGISTRY).orElseGet(TokenSet::new);
        tokenSet.apply(STATUS_REGISTRY, new TokenApi.TokenResponse(accessToken, "refresh-token"));
        tokenSetRepository.save(tokenSet);
    }

    private String storedAccessToken() {
        return tokenSetRepository.findById(STATUS_REGISTRY).orElseThrow().getAccessToken();
    }

    private void holdLockAsOtherInstance() {
        jdbcTemplate.update("""
                INSERT INTO shedlock(name, lock_until, locked_at, locked_by)
                VALUES (?, timezone('utc', CURRENT_TIMESTAMP) + interval '30 seconds', timezone('utc', CURRENT_TIMESTAMP), ?)
                ON CONFLICT (name) DO UPDATE
                SET lock_until = EXCLUDED.lock_until, locked_at = EXCLUDED.locked_at, locked_by = EXCLUDED.locked_by
                """, TOKEN_REFRESH_LOCK, OTHER_INSTANCE);
    }

    private void releaseLockOfOtherInstance() {
        jdbcTemplate.update("""
                UPDATE shedlock SET lock_until = timezone('utc', CURRENT_TIMESTAMP)
                WHERE name = ? AND locked_by = ?
                """, TOKEN_REFRESH_LOCK, OTHER_INSTANCE);
    }
}
