package ch.admin.bj.swiyu.issuer.common.config;

import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

import java.net.URL;
import java.time.Duration;
import java.util.UUID;

@Validated
@ConfigurationProperties(prefix = "swiyu")
public record SwiyuProperties(
        @NotNull RegistryProperties statusRegistry,
        @NotNull UUID businessPartnerId,
        TrustRegistryProperties trustRegistry) {
    /**
     * Configuration properties for the Status Registry API.
     *
     * @param tokenRefreshLockAtMost  how long the distributed token refresh lock is held at most, so that the lock
     *                                of an instance that died while refreshing expires after this time
     * @param tokenRefreshWaitTimeout how long a request rejected by the Status Registry waits for a token refreshed
     *                                by another request or instance before it fails
     * @param uploadSlotWaitTimeout   how long an upload to the Status Registry waits for a free upload slot before
     *                                it fails
     */
    public record RegistryProperties(
            @NotNull URL apiUrl,
            @NotNull URL tokenUrl,
            @NotNull Duration tokenRefreshInterval,
            @Size(min = 1) // workaround as we want to allow null bit not empty strings.
            // See:https://stackoverflow.com/questions/31132477/java-annotation-for-null-but-neither-empty-nor-blank
            String bootstrapRefreshToken,
            @NotNull Boolean enableRefreshTokenFlow,
            @NotEmpty @NotNull String customerKey,
            @NotEmpty @NotNull String customerSecret,
            @DefaultValue("PT2M") Duration tokenRefreshLockAtMost,
            @DefaultValue("PT30S") Duration tokenRefreshWaitTimeout,
            @DefaultValue("PT10S") Duration uploadSlotWaitTimeout) {
    }

    /**
     * Configuration properties for the Trust Registry sidechannel API.
     * Optional – if not configured, trust statement caching is disabled.
     */
    public record TrustRegistryProperties(
            @NotNull URL apiUrl,
            long maxCacheSize,
            long clockSkewBufferSeconds,
            long maxCacheTtlSeconds,
            long requestBackoffSeconds) {
    }
}
