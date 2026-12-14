package ch.admin.bj.swiyu.issuer.common.config;

import jakarta.validation.constraints.NotNull;
import lombok.Getter;
import lombok.Setter;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;

@Slf4j
@Validated
@Getter
@Setter
@ConfigurationProperties(prefix = "application.status-list")
public class StatusListProperties extends SignatureConfigurationWithHsm {
    /**
     * Configured limitation to the status list,
     * preventing accidental creation of status lists too large for sensible use.
     */
    private int statusListSizeLimit;

    /**
     * Time-to-live for cached status list entries.
     * This value is used by the wallets cache to determine
     * how long a retrieved or computed status list should be kept before it
     * is considered stale.
     */
    @NotNull
    private Duration statusListCacheTime = Duration.ofMinutes(15);

    /**
     * Expiration duration for a status list artifact itself.
     * Represents how long a generated status list remains valid.
     */
    @NotNull
    private Duration statusListExpirationTime = Duration.ofDays(365);

    /**
     * Maximum time a status change request waits for the publication lock of a status list (held by an upload of
     * another request or instance) before it reports the publication as pending.
     */
    @NotNull
    private Duration publicationLockWait = Duration.ofSeconds(10);

    /**
     * Lease of the publication lock of a status list. If an instance stops while uploading, other instances can take
     * the lock over once the lease has expired. Should be longer than the slowest expected upload.
     */
    @NotNull
    private Duration publicationLockLease = Duration.ofSeconds(60);
}
