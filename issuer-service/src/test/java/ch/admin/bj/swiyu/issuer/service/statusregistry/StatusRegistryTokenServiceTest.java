package ch.admin.bj.swiyu.issuer.service.statusregistry;

import ch.admin.bj.swiyu.issuer.common.config.SwiyuProperties;
import ch.admin.bj.swiyu.issuer.common.lock.GlobalLocksType;
import ch.admin.bj.swiyu.issuer.domain.ecosystem.TokenApi;
import ch.admin.bj.swiyu.issuer.domain.ecosystem.TokenSet;
import ch.admin.bj.swiyu.issuer.domain.ecosystem.TokenSetRepository;
import net.javacrumbs.shedlock.core.DefaultLockingTaskExecutor;
import net.javacrumbs.shedlock.core.LockAssert;
import net.javacrumbs.shedlock.core.LockConfiguration;
import net.javacrumbs.shedlock.core.LockProvider;
import net.javacrumbs.shedlock.core.LockingTaskExecutor;
import net.javacrumbs.shedlock.core.SimpleLock;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.mockito.MockitoAnnotations;

import java.net.MalformedURLException;
import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static ch.admin.bj.swiyu.issuer.domain.ecosystem.EcosystemApiType.STATUS_REGISTRY;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.within;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

class StatusRegistryTokenServiceTest {

    private static final Duration LOCK_AT_MOST = Duration.ofMinutes(2);

    @Mock
    private SwiyuProperties swiyuProperties;

    @Mock
    private TokenSetRepository tokenSetRepository;

    @Mock
    private LockingTaskExecutor lockingTaskExecutor;

    @Mock
    private TokenApi statusRegistryTokenApi;

    @Mock
    private SwiyuProperties.RegistryProperties registryProperties;

    private StatusRegistryTokenService service;

    private AutoCloseable mocks;

    /**
     * Token set "stored in the database" for tests that use {@link #useInMemoryTokenStore}.
     */
    private final AtomicReference<TokenApi.TokenResponse> storedTokens = new AtomicReference<>();

    private final InMemoryLockProvider lockProvider = new InMemoryLockProvider();

    @BeforeEach
    void setUp() throws MalformedURLException {
        mocks = MockitoAnnotations.openMocks(this);

        // Setup default mock behavior for SwiyuProperties
        when(swiyuProperties.statusRegistry()).thenReturn(registryProperties);
        when(registryProperties.customerKey()).thenReturn("test-customer-key");
        when(registryProperties.customerSecret()).thenReturn("test-customer-secret");
        when(registryProperties.enableRefreshTokenFlow()).thenReturn(true);
        when(registryProperties.bootstrapRefreshToken()).thenReturn("bootstrap-refresh-token");
        when(registryProperties.apiUrl()).thenReturn(URI.create("https://api.example.com").toURL());
        when(registryProperties.tokenUrl()).thenReturn(URI.create("https://token.example.com").toURL());
        when(registryProperties.tokenRefreshInterval()).thenReturn(Duration.ofMinutes(30));
        when(registryProperties.tokenRefreshLockAtMost()).thenReturn(LOCK_AT_MOST);
        when(registryProperties.tokenRefreshWaitTimeout()).thenReturn(Duration.ofSeconds(5));
        when(swiyuProperties.businessPartnerId()).thenReturn(UUID.randomUUID());

        service = new StatusRegistryTokenService(
                swiyuProperties,
                tokenSetRepository,
                lockingTaskExecutor,
                statusRegistryTokenApi
        );
    }

    @AfterEach
    void tearDown() throws Exception {
        if (mocks != null) {
            mocks.close();
        }
    }

    @Test
    void getAccessToken_whenTokenExists_thenReturnsToken() {
        // Given
        TokenSet tokenSet = new TokenSet();
        TokenApi.TokenResponse tokenResponse = new TokenApi.TokenResponse("access-token-123", "refresh-token-123");
        tokenSet.apply(STATUS_REGISTRY, tokenResponse);

        when(tokenSetRepository.findById(STATUS_REGISTRY)).thenReturn(Optional.of(tokenSet));

        // When
        String accessToken = service.getAccessToken();

        // Then
        assertThat(accessToken).isEqualTo("access-token-123");
        verify(tokenSetRepository).findById(STATUS_REGISTRY);
    }

    @Test
    void getAccessToken_whenTokenDoesNotExist_thenThrowsIllegalStateException() {
        // Given
        when(tokenSetRepository.findById(STATUS_REGISTRY)).thenReturn(Optional.empty());

        // When & Then
        IllegalStateException exception = assertThrows(IllegalStateException.class, () -> service.getAccessToken());
        assertThat(exception.getMessage()).contains("Failed to lookup authorization token");
        verify(tokenSetRepository).findById(STATUS_REGISTRY);
    }

    @Test
    void newTokenRefreshLockConfiguration_whenCalled_thenStartsNowWithConfiguredLockAtMost() {
        // When
        LockConfiguration lockConfiguration = service.newTokenRefreshLockConfiguration();

        // Then
        assertThat(lockConfiguration.getName()).isEqualTo(GlobalLocksType.STATUS_REGISTRY_TOKEN_MANAGER_TOKEN_REFRESH.getLockId());
        assertThat(lockConfiguration.getLockAtMostFor()).isEqualTo(LOCK_AT_MOST);
        assertThat(lockConfiguration.getLockAtMostUntil())
                .isCloseTo(Instant.now().plus(LOCK_AT_MOST), within(5, ChronoUnit.SECONDS));
    }

    @Test
    void refreshAccessToken_whenStoredTokenDiffersFromRejectedOne_thenReturnsStoredTokenWithoutRefresh() {
        // Given
        useInMemoryTokenStore("already-refreshed-access", "refresh");

        // When
        String accessToken = service.refreshAccessToken("rejected-access");

        // Then
        assertThat(accessToken).isEqualTo("already-refreshed-access");
        verifyNoInteractions(lockingTaskExecutor, statusRegistryTokenApi);
    }

    @Test
    void refreshAccessToken_whenLockIsFree_thenRefreshesAndStoresNewToken() {
        // Given
        useInMemoryTokenStore("rejected-access", "old-refresh");
        respondFromTokenEndpoint(Duration.ZERO);
        var lockingService = serviceWithInMemoryLock();

        // When
        String accessToken = lockingService.refreshAccessToken("rejected-access");

        // Then
        assertThat(accessToken).isEqualTo("new-access");
        assertThat(storedTokens.get().access_token()).isEqualTo("new-access");
        verify(statusRegistryTokenApi).getNewToken(any(), any(), eq("old-refresh"), eq("refresh_token"));
    }

    @Test
    void refreshAccessToken_whenLockIsHeldElsewhere_thenWaitsForAndReusesTokenStoredByLockHolder() throws Exception {
        // Given
        useInMemoryTokenStore("rejected-access", "old-refresh");
        lockProvider.holdByOtherInstance();
        var lockingService = serviceWithInMemoryLock();
        var otherInstance = Executors.newSingleThreadScheduledExecutor();

        try {
            otherInstance.schedule(() -> storedTokens.set(new TokenApi.TokenResponse("other-instance-access", "r")),
                    300, TimeUnit.MILLISECONDS);

            // When
            String accessToken = lockingService.refreshAccessToken("rejected-access");

            // Then
            assertThat(accessToken).isEqualTo("other-instance-access");
            verifyNoInteractions(statusRegistryTokenApi);
        } finally {
            otherInstance.shutdownNow();
        }
    }

    @Test
    void refreshAccessToken_whenLockIsReleasedWithoutNewToken_thenRefreshesItself() throws Exception {
        // Given
        useInMemoryTokenStore("rejected-access", "old-refresh");
        respondFromTokenEndpoint(Duration.ZERO);
        lockProvider.holdByOtherInstance();
        var lockingService = serviceWithInMemoryLock();
        var otherInstance = Executors.newSingleThreadScheduledExecutor();

        try {
            otherInstance.schedule(lockProvider::releaseByOtherInstance, 300, TimeUnit.MILLISECONDS);

            // When
            String accessToken = lockingService.refreshAccessToken("rejected-access");

            // Then
            assertThat(accessToken).isEqualTo("new-access");
            verify(statusRegistryTokenApi).getNewToken(any(), any(), any(), any());
        } finally {
            otherInstance.shutdownNow();
        }
    }

    @Test
    void refreshAccessToken_whenNoNewTokenWithinWaitTimeout_thenThrowsStatusRegistryTokenRefreshException() {
        // Given
        when(registryProperties.tokenRefreshWaitTimeout()).thenReturn(Duration.ofMillis(300));
        useInMemoryTokenStore("rejected-access", "old-refresh");
        lockProvider.holdByOtherInstance();
        var lockingService = serviceWithInMemoryLock();
        var started = System.nanoTime();

        // When & Then
        var exception = assertThrows(StatusRegistryTokenRefreshException.class,
                () -> lockingService.refreshAccessToken("rejected-access"));
        assertThat(exception.getMessage()).contains("PT0.3S");
        assertThat(Duration.ofNanos(System.nanoTime() - started)).isGreaterThanOrEqualTo(Duration.ofMillis(300));
        verifyNoInteractions(statusRegistryTokenApi);
    }

    @Test
    void refreshAccessToken_whenLockExecutionFails_thenThrowsStatusRegistryTokenRefreshException() throws Throwable {
        // Given
        useInMemoryTokenStore("rejected-access", "old-refresh");
        when(lockingTaskExecutor.executeWithLock(any(LockingTaskExecutor.TaskWithResult.class), any(LockConfiguration.class)))
                .thenThrow(new IllegalStateException("Lock execution failed"));

        // When & Then
        assertThrows(StatusRegistryTokenRefreshException.class, () -> service.refreshAccessToken("rejected-access"));
        verify(lockingTaskExecutor).executeWithLock(any(LockingTaskExecutor.TaskWithResult.class), any(LockConfiguration.class));
    }

    @Test
    void refreshAccessToken_whenRejectedConcurrently_thenAllRequestsGetNewTokenFromSingleRefresh() throws Exception {
        // Given
        useInMemoryTokenStore("rejected-access", "old-refresh");
        respondFromTokenEndpoint(Duration.ofMillis(300));
        var lockingService = serviceWithInMemoryLock();
        var concurrentRequests = 8;
        var executor = Executors.newFixedThreadPool(concurrentRequests);
        var start = new CountDownLatch(1);
        var results = new ArrayList<Future<String>>();

        try {
            for (int i = 0; i < concurrentRequests; i++) {
                results.add(executor.submit(() -> {
                    start.await();
                    return lockingService.refreshAccessToken("rejected-access");
                }));
            }

            // When
            start.countDown();

            // Then
            for (var result : results) {
                assertThat(result.get(10, TimeUnit.SECONDS)).isEqualTo("new-access");
            }
            verify(statusRegistryTokenApi, times(1)).getNewToken(any(), any(), any(), any());
        } finally {
            executor.shutdownNow();
        }
    }

    @Test
    void requestNewTokenSet_whenOtherInstanceStoredTokenSetDuringRefresh_thenKeepsStoredTokenSet() {
        // Given
        TokenSet before = new TokenSet();
        before.apply(STATUS_REGISTRY, new TokenApi.TokenResponse("old-access", "old-refresh"));
        TokenSet storedByOtherInstance = new TokenSet();
        storedByOtherInstance.apply(STATUS_REGISTRY, new TokenApi.TokenResponse("other-access", "other-refresh"));

        when(tokenSetRepository.findById(STATUS_REGISTRY))
                .thenReturn(Optional.of(before))
                .thenReturn(Optional.of(storedByOtherInstance));
        when(statusRegistryTokenApi.getNewToken(any(), any(), any(), any()))
                .thenReturn(new TokenApi.TokenResponse("late-access", "late-refresh"));

        // When
        TokenSet result;
        try (MockedStatic<LockAssert> lockAssert = Mockito.mockStatic(LockAssert.class)) {
            lockAssert.when(LockAssert::assertLocked).then(invocation -> null);
            result = service.requestNewTokenSet();
        }

        // Then
        assertThat(result.getAccessToken()).isEqualTo("other-access");
        verify(tokenSetRepository, never()).save(any(TokenSet.class));
    }

    @Test
    void requestNewTokenSet_withExistingDbToken_thenRefreshesUsingDbToken() {
        // Given
        TokenSet existingTokenSet = new TokenSet();
        TokenApi.TokenResponse existingResponse = new TokenApi.TokenResponse("old-access", "old-refresh");
        existingTokenSet.apply(STATUS_REGISTRY, existingResponse);

        TokenApi.TokenResponse newResponse = new TokenApi.TokenResponse("new-access", "new-refresh");

        when(tokenSetRepository.findById(STATUS_REGISTRY)).thenReturn(Optional.of(existingTokenSet));
        when(statusRegistryTokenApi.getNewToken(
                eq("test-customer-key"),
                eq("test-customer-secret"),
                eq("old-refresh"),
                eq("refresh_token")
        )).thenReturn(newResponse);
        when(tokenSetRepository.save(any(TokenSet.class))).thenAnswer(invocation -> invocation.getArgument(0));

        // When
        TokenSet result;
        try (MockedStatic<LockAssert> lockAssert = Mockito.mockStatic(LockAssert.class)) {
            lockAssert.when(LockAssert::assertLocked).then(invocation -> null);
            result = service.requestNewTokenSet();
        }

        // Then
        assertThat(result).isNotNull();
        assertThat(result.getAccessToken()).isEqualTo("new-access");
        assertThat(result.getRefreshToken()).isEqualTo("new-refresh");
        verify(statusRegistryTokenApi).getNewToken(
                eq("test-customer-key"),
                eq("test-customer-secret"),
                eq("old-refresh"),
                eq("refresh_token")
        );
        verify(tokenSetRepository).save(any(TokenSet.class));
    }

    @Test
    void requestNewTokenSet_withNoDbToken_thenUsesBootstrapToken() {
        // Given
        TokenApi.TokenResponse newResponse = new TokenApi.TokenResponse("bootstrap-access", "bootstrap-refresh");

        when(tokenSetRepository.findById(STATUS_REGISTRY)).thenReturn(Optional.empty());
        when(statusRegistryTokenApi.getNewToken(
                eq("test-customer-key"),
                eq("test-customer-secret"),
                eq("bootstrap-refresh-token"),
                eq("refresh_token")
        )).thenReturn(newResponse);
        when(tokenSetRepository.save(any(TokenSet.class))).thenAnswer(invocation -> invocation.getArgument(0));

        // When
        TokenSet result;
        try (MockedStatic<LockAssert> lockAssert = Mockito.mockStatic(LockAssert.class)) {
            lockAssert.when(LockAssert::assertLocked).then(invocation -> null);
            result = service.requestNewTokenSet();
        }

        // Then
        assertThat(result).isNotNull();
        assertThat(result.getAccessToken()).isEqualTo("bootstrap-access");
        assertThat(result.getRefreshToken()).isEqualTo("bootstrap-refresh");
        verify(statusRegistryTokenApi).getNewToken(
                eq("test-customer-key"),
                eq("test-customer-secret"),
                eq("bootstrap-refresh-token"),
                eq("refresh_token")
        );
        verify(tokenSetRepository).save(any(TokenSet.class));
    }

    @Test
    void requestNewTokenSet_withDbTokenFailure_thenFallsBackToBootstrap() {
        // Given
        TokenSet existingTokenSet = new TokenSet();
        TokenApi.TokenResponse existingResponse = new TokenApi.TokenResponse("old-access", "old-refresh");
        existingTokenSet.apply(STATUS_REGISTRY, existingResponse);

        TokenApi.TokenResponse bootstrapResponse = new TokenApi.TokenResponse("bootstrap-access", "bootstrap-refresh");

        when(tokenSetRepository.findById(STATUS_REGISTRY)).thenReturn(Optional.of(existingTokenSet));
        when(statusRegistryTokenApi.getNewToken(
                eq("test-customer-key"),
                eq("test-customer-secret"),
                eq("old-refresh"),
                eq("refresh_token")
        )).thenThrow(new RuntimeException("DB token expired"));
        when(statusRegistryTokenApi.getNewToken(
                eq("test-customer-key"),
                eq("test-customer-secret"),
                eq("bootstrap-refresh-token"),
                eq("refresh_token")
        )).thenReturn(bootstrapResponse);
        when(tokenSetRepository.save(any(TokenSet.class))).thenAnswer(invocation -> invocation.getArgument(0));

        // When
        TokenSet result;
        try (MockedStatic<LockAssert> lockAssert = Mockito.mockStatic(LockAssert.class)) {
            lockAssert.when(LockAssert::assertLocked).then(invocation -> null);
            result = service.requestNewTokenSet();
        }

        // Then
        assertThat(result).isNotNull();
        assertThat(result.getAccessToken()).isEqualTo("bootstrap-access");
        assertThat(result.getRefreshToken()).isEqualTo("bootstrap-refresh");
        verify(statusRegistryTokenApi).getNewToken(
                eq("test-customer-key"),
                eq("test-customer-secret"),
                eq("old-refresh"),
                eq("refresh_token")
        );
        verify(statusRegistryTokenApi).getNewToken(
                eq("test-customer-key"),
                eq("test-customer-secret"),
                eq("bootstrap-refresh-token"),
                eq("refresh_token")
        );
        verify(tokenSetRepository).save(any(TokenSet.class));
    }

    @Test
    void requestNewTokenSet_withRefreshTokenFlowDisabled_thenUsesClientCredentials() {
        // Given
        when(registryProperties.enableRefreshTokenFlow()).thenReturn(false);

        TokenApi.TokenResponse newResponse = new TokenApi.TokenResponse("client-credentials-access", null);

        when(tokenSetRepository.findById(STATUS_REGISTRY)).thenReturn(Optional.empty());
        when(statusRegistryTokenApi.getNewToken(
                eq("test-customer-key"),
                eq("test-customer-secret"),
                eq("client_credentials")
        )).thenReturn(newResponse);
        when(tokenSetRepository.save(any(TokenSet.class))).thenAnswer(invocation -> invocation.getArgument(0));

        // When
        TokenSet result;
        try (MockedStatic<LockAssert> lockAssert = Mockito.mockStatic(LockAssert.class)) {
            lockAssert.when(LockAssert::assertLocked).then(invocation -> null);
            result = service.requestNewTokenSet();
        }

        // Then
        assertThat(result).isNotNull();
        assertThat(result.getAccessToken()).isEqualTo("client-credentials-access");
        verify(statusRegistryTokenApi).getNewToken(
                eq("test-customer-key"),
                eq("test-customer-secret"),
                eq("client_credentials")
        );
        verify(tokenSetRepository).save(any(TokenSet.class));
    }

    @Test
    void bootstrapTokenSetRefresh_shouldExecuteWithLock() {
        // Given
        doAnswer(invocation -> {
            Runnable runnable = invocation.getArgument(0);
            runnable.run();
            return null;
        }).when(lockingTaskExecutor).executeWithLock(any(Runnable.class), any(LockConfiguration.class));

        TokenApi.TokenResponse newResponse = new TokenApi.TokenResponse("bootstrap-access", "bootstrap-refresh");
        when(tokenSetRepository.findById(STATUS_REGISTRY)).thenReturn(Optional.empty());
        when(statusRegistryTokenApi.getNewToken(any(), any(), any(), any())).thenReturn(newResponse);
        when(tokenSetRepository.save(any(TokenSet.class))).thenAnswer(invocation -> invocation.getArgument(0));

        // When
        try (MockedStatic<LockAssert> lockAssert = Mockito.mockStatic(LockAssert.class)) {
            lockAssert.when(LockAssert::assertLocked).then(invocation -> null);
            service.bootstrapTokenSetRefresh();
        }

        // Then
        verify(lockingTaskExecutor).executeWithLock(any(Runnable.class), any(LockConfiguration.class));
    }

    @Test
    void bootstrapTokenSetRefresh_whenFails_shouldLogError() {
        // Given
        doAnswer(invocation -> {
            Runnable runnable = invocation.getArgument(0);
            runnable.run();
            return null;
        }).when(lockingTaskExecutor).executeWithLock(any(Runnable.class), any(LockConfiguration.class));

        when(tokenSetRepository.findById(STATUS_REGISTRY)).thenReturn(Optional.empty());
        when(statusRegistryTokenApi.getNewToken(any(), any(), any(), any()))
                .thenThrow(new RuntimeException("Bootstrap failed"));

        // When
        try (MockedStatic<LockAssert> lockAssert = Mockito.mockStatic(LockAssert.class)) {
            lockAssert.when(LockAssert::assertLocked).then(invocation -> null);
            // Should not throw, just log error
            service.bootstrapTokenSetRefresh();
        }

        // Then
        verify(lockingTaskExecutor).executeWithLock(any(Runnable.class), any(LockConfiguration.class));
    }

    private StatusRegistryTokenService serviceWithInMemoryLock() {
        return new StatusRegistryTokenService(
                swiyuProperties,
                tokenSetRepository,
                new DefaultLockingTaskExecutor(lockProvider),
                statusRegistryTokenApi);
    }

    /**
     * Lets the repository mock behave like the database: every read returns a new entity with the stored values.
     */
    private void useInMemoryTokenStore(String accessToken, String refreshToken) {
        storedTokens.set(new TokenApi.TokenResponse(accessToken, refreshToken));
        when(tokenSetRepository.findById(STATUS_REGISTRY)).thenAnswer(invocation ->
                Optional.ofNullable(storedTokens.get()).map(StatusRegistryTokenServiceTest::tokenSet));
        when(tokenSetRepository.save(any(TokenSet.class))).thenAnswer(invocation -> {
            TokenSet tokenSet = invocation.getArgument(0);
            storedTokens.set(new TokenApi.TokenResponse(tokenSet.getAccessToken(), tokenSet.getRefreshToken()));
            return tokenSet;
        });
    }

    private void respondFromTokenEndpoint(Duration delay) {
        when(statusRegistryTokenApi.getNewToken(any(), any(), any(), any())).thenAnswer(invocation -> {
            Thread.sleep(delay);
            return new TokenApi.TokenResponse("new-access", "new-refresh");
        });
    }

    private static TokenSet tokenSet(TokenApi.TokenResponse tokens) {
        var tokenSet = new TokenSet();
        tokenSet.apply(STATUS_REGISTRY, tokens);
        return tokenSet;
    }

    /**
     * Non-blocking lock like the ShedLock JDBC provider: a lock attempt fails immediately if the lock is held.
     */
    private static final class InMemoryLockProvider implements LockProvider {
        private final AtomicBoolean locked = new AtomicBoolean();

        @Override
        public Optional<SimpleLock> lock(LockConfiguration lockConfiguration) {
            if (!locked.compareAndSet(false, true)) {
                return Optional.empty();
            }
            return Optional.of(() -> locked.set(false));
        }

        void holdByOtherInstance() {
            locked.set(true);
        }

        void releaseByOtherInstance() {
            locked.set(false);
        }
    }
}
