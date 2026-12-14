package ch.admin.bj.swiyu.issuer.service.statusregistry;

import ch.admin.bj.swiyu.issuer.common.config.SwiyuProperties;
import ch.admin.bj.swiyu.issuer.common.lock.GlobalLocksType;
import ch.admin.bj.swiyu.issuer.domain.ecosystem.TokenApi;
import ch.admin.bj.swiyu.issuer.domain.ecosystem.TokenSet;
import ch.admin.bj.swiyu.issuer.domain.ecosystem.TokenSetRepository;
import jakarta.annotation.PostConstruct;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import net.javacrumbs.shedlock.core.LockAssert;
import net.javacrumbs.shedlock.core.LockConfiguration;
import net.javacrumbs.shedlock.core.LockingTaskExecutor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

import static ch.admin.bj.swiyu.issuer.domain.ecosystem.EcosystemApiType.STATUS_REGISTRY;

/**
 * Service for managing OAuth token sets for the Status Registry API in the Swiyu ecosystem.
 * <p>
 * This service is responsible for securely obtaining, refreshing, and storing OAuth token sets
 * required to access the Status Registry. It supports both the client_credentials and refresh_token
 * grant types, and is designed for safe operation in horizontally scaled (clustered) environments
 * using distributed locking (ShedLock).
 * </p>
 *
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class StatusRegistryTokenService {
    /**
     * Minimum time the token refresh lock is held, so that instances whose scheduled refresh starts at almost the
     * same time do not refresh the token set twice.
     */
    private static final Duration TOKEN_REFRESH_LOCK_AT_LEAST = Duration.ofSeconds(1);
    /**
     * Pause between two attempts of a request that waits for a token refreshed by another request or instance.
     */
    private static final Duration TOKEN_REFRESH_RETRY_INTERVAL = Duration.ofMillis(200);

    private final SwiyuProperties swiyuProperties;
    private final TokenSetRepository tokenSetRepository;
    private final LockingTaskExecutor lockingTaskExecutor;

    private final TokenApi statusRegistryTokenApi;

    /**
     * Initializes the token set at application startup. Uses distributed lock to ensure only one instance runs this.
     */
    @PostConstruct
    void bootstrapTokenSetRefresh() {
        lockingTaskExecutor.executeWithLock(
                (Runnable) () -> {
                    log.info("Bootstrapping Status Registry OAuth token set with this instance (application startup).");
                    try {
                        requestNewTokenSet();
                    } catch (Exception e) {
                        log.error("Could not update Status Registry OAuth token set during bootstrap. Refresh token might be already used or misconfigured.", e);
                    }
                },
                newTokenRefreshLockConfiguration());
    }

    /**
     * Creates the configuration of the distributed lock that guards every refresh of the token set.
     * <p>
     * A new configuration is needed for every lock attempt: ShedLock derives the absolute lock times (lock at most
     * until, lock at least until) from the creation time of the configuration, so a configuration created once would
     * describe a lock that expired long ago.
     * </p>
     *
     * @return lock configuration for a token refresh starting now
     */
    public LockConfiguration newTokenRefreshLockConfiguration() {
        return new LockConfiguration(
                Instant.now(),
                GlobalLocksType.STATUS_REGISTRY_TOKEN_MANAGER_TOKEN_REFRESH.getLockId(),
                swiyuProperties.statusRegistry().tokenRefreshLockAtMost(),
                TOKEN_REFRESH_LOCK_AT_LEAST);
    }

    /**
     * Returns the current access token for the Status Registry API.
     *
     * @return Encoded access token
     */
    @Transactional(readOnly = true)
    public String getAccessToken() {
        var dbData = tokenSetRepository.findById(STATUS_REGISTRY)
                .orElseThrow(() -> new IllegalStateException("Failed to lookup authorization token for accessing the " +
                        "status registry. There was no token provided under the key 'STATUS_REGISTRY'."));
        return dbData.getAccessToken();
    }

    /**
     * Returns an access token to retry a request that the Status Registry rejected with the given access token.
     * <p>
     * If the stored access token differs from the rejected one, another request or instance has already refreshed the
     * token set and the stored token is returned. Otherwise the token set is refreshed while holding the distributed
     * token refresh lock. If another request or instance holds the lock, this method waits until a new token is stored
     * or the lock becomes free, for at most {@code swiyu.status-registry.token-refresh-wait-timeout}.
     * </p>
     * <p>
     * Runs without a transaction, so that every read sees the tokens stored by other instances and a refreshed token
     * set is committed before the lock is released.
     * </p>
     *
     * @param rejectedAccessToken the access token the Status Registry rejected
     * @return an access token that differs from the rejected one
     * @throws StatusRegistryTokenRefreshException if the refresh fails or no new token is available in time
     */
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public String refreshAccessToken(String rejectedAccessToken) {
        var waitTimeout = swiyuProperties.statusRegistry().tokenRefreshWaitTimeout();
        var deadline = System.nanoTime() + waitTimeout.toNanos();
        while (true) {
            var storedToken = findAccessTokenOtherThan(rejectedAccessToken);
            if (storedToken.isPresent()) {
                log.debug("Retrying with the Status Registry access token refreshed by another request or instance.");
                return storedToken.get();
            }
            var refreshedToken = refreshWithLock(rejectedAccessToken);
            if (refreshedToken.isPresent()) {
                return refreshedToken.get();
            }
            if (System.nanoTime() - deadline >= 0) {
                throw new StatusRegistryTokenRefreshException(("No new Status Registry access token within %s, "
                        + "the token refresh lock is held by another request or instance.").formatted(waitTimeout));
            }
            log.debug("Status Registry token refresh lock is held by another request or instance, "
                    + "waiting for the new token.");
            pauseBeforeNextAttempt();
        }
    }

    /**
     * Refreshes the token set if the refresh lock is free.
     *
     * @return the new access token, or empty if another request or instance holds the lock
     */
    private Optional<String> refreshWithLock(String rejectedAccessToken) {
        LockingTaskExecutor.TaskResult<String> result;
        try {
            result = lockingTaskExecutor.executeWithLock(
                    () -> findAccessTokenOtherThan(rejectedAccessToken)
                            .orElseGet(() -> requestNewTokenSet().getAccessToken()),
                    newTokenRefreshLockConfiguration());
        } catch (Error e) {
            throw e;
        } catch (Throwable e) {
            throw new StatusRegistryTokenRefreshException("Failed to refresh the Status Registry access token.", e);
        }
        return result.wasExecuted() ? Optional.of(result.getResult()) : Optional.empty();
    }

    private Optional<String> findAccessTokenOtherThan(String rejectedAccessToken) {
        return tokenSetRepository.findById(STATUS_REGISTRY)
                .map(TokenSet::getAccessToken)
                .filter(accessToken -> !accessToken.equals(rejectedAccessToken));
    }

    private static void pauseBeforeNextAttempt() {
        try {
            Thread.sleep(TOKEN_REFRESH_RETRY_INTERVAL);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new StatusRegistryTokenRefreshException(
                    "Interrupted while waiting for a new Status Registry access token.", e);
        }
    }

    /**
     * Requests a new token set from the provider using the given refresh token or client credentials.
     *
     * @param refreshToken Optional refresh token
     * @return Token provider response
     */
    private TokenApi.TokenResponse getTokenResponse(String refreshToken) {
        var prop = swiyuProperties.statusRegistry();
        if (prop.enableRefreshTokenFlow() && refreshToken != null) {
            log.info("Refreshing Status Registry OAuth access and refresh token with existing refresh token and secret grant_type: refresh_token");
            return statusRegistryTokenApi.getNewToken(
                    prop.customerKey(),
                    prop.customerSecret(),
                    refreshToken,
                    "refresh_token");
        }
        if (prop.enableRefreshTokenFlow()) {
            log.debug("Refresh token flow enabled but no refresh token provided. Falling back to client_credentials grant type.");
        } else {
            log.info("Refreshing Status Registry OAuth token set with grant_type: client_credentials (no refresh token used).");
        }
        return statusRegistryTokenApi.getNewToken(
                prop.customerKey(),
                prop.customerSecret(),
                "client_credentials");
    }

    /**
     * Refreshes and persists the OAuth token set for the Status Registry API.
     * <p>
     * This method must be called only when the distributed lock for the Status Registry token is held.
     * It attempts to refresh the token set using the refresh token from the database. If this fails,
     * or if no token exists in the database, it falls back to using the bootstrap refresh token from the configuration.
     * The new token set is then saved to the database, unless another instance stored a different token set while
     * the token provider was called. This happens if the lock expired in the meantime (see
     * {@code swiyu.status-registry.token-refresh-lock-at-most}); the token set of the other instance is kept then.
     * </p>
     *
     * <b>Locking:</b> This method asserts that the ShedLock lock is held. Do not call this method outside a locked context.
     *
     * @return the newly obtained and persisted {@link TokenSet}
     * @throws IllegalStateException if called without the required lock
     */
    public TokenSet requestNewTokenSet() {
        LockAssert.assertLocked();

        var dbData = tokenSetRepository.findById(STATUS_REGISTRY);
        var previousAccessToken = dbData.map(TokenSet::getAccessToken).orElse(null);

        TokenApi.TokenResponse tokenResponse = dbData
                .flatMap(token -> Optional.ofNullable(this.tryRefreshWithDbToken(token)))
                .orElseGet(this::refreshWithBootstrapToken);

        var storedData = tokenSetRepository.findById(STATUS_REGISTRY);
        if (storedData.isPresent() && !Objects.equals(previousAccessToken, storedData.get().getAccessToken())) {
            log.warn("Status Registry OAuth token set was updated by another instance during this refresh. "
                    + "Keeping the stored token set.");
            return storedData.get();
        }

        // save new token set data to db
        TokenSet tokenSet = storedData.orElseGet(TokenSet::new);
        tokenSet.apply(STATUS_REGISTRY, tokenResponse);
        log.info("Status Registry OAuth token set updated successfully in DB.");
        return tokenSetRepository.save(tokenSet);
    }

    private TokenApi.TokenResponse tryRefreshWithDbToken(TokenSet dbTokenSet) {
        try {
            // if initialized: try it with the token in the DB

            var tokenResponse = getTokenResponse(dbTokenSet.getRefreshToken());
            log.info("Status Registry OAuth refresh token set based on refresh token in DB");
            return tokenResponse;

        } catch (Exception e) {
            log.error("Failed to refresh Status Registry OAuth token set with DB token. Falling back to bootstrap token.", e);
            return null;
        }

    }

    private TokenApi.TokenResponse refreshWithBootstrapToken() {
        // if initialized, but it did not work with the DB token: try with the bootstrap token
        // this is the case after the service did not run the auth flow for more than 7 days
        log.warn("Status Registry OAuth refresh token set based on bootstrap configuration (no token in DB or DB token invalid). Using bootstrap refresh token.");
        return getTokenResponse(swiyuProperties.statusRegistry().bootstrapRefreshToken());
    }
}