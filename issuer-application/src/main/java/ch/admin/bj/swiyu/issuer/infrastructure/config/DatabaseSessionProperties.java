package ch.admin.bj.swiyu.issuer.infrastructure.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.boot.convert.DurationUnit;

import java.time.Duration;
import java.time.temporal.ChronoUnit;

/**
 * PostgreSQL session settings applied to every pooled database connection.
 *
 * @param idleInTransactionTimeout how long a connection may stay idle inside an open transaction before PostgreSQL
 *                                 ends the session and releases its locks ({@code idle_in_transaction_session_timeout}).
 *                                 This frees the row locks of an instance that froze in the middle of a transaction.
 *                                 Must exceed the longest pause inside a transaction, such as an HTTP call made while
 *                                 the transaction is open. Plain numbers are seconds; {@code 0} disables the timeout.
 */
@ConfigurationProperties("application.database")
public record DatabaseSessionProperties(
        @DefaultValue("120s") @DurationUnit(ChronoUnit.SECONDS) Duration idleInTransactionTimeout) {

    /**
     * Largest value PostgreSQL accepts for {@code idle_in_transaction_session_timeout}, in milliseconds.
     */
    static final long MAX_IDLE_IN_TRANSACTION_TIMEOUT_MILLIS = Integer.MAX_VALUE;

    private static final String PROPERTY = "application.database.idle-in-transaction-timeout";

    public DatabaseSessionProperties {
        if (idleInTransactionTimeout == null) {
            throw new IllegalArgumentException(PROPERTY + " must be set");
        }
        if (idleInTransactionTimeout.isNegative()) {
            throw new IllegalArgumentException(PROPERTY + " must not be negative");
        }
        if (!idleInTransactionTimeout.isZero() && idleInTransactionTimeout.toMillis() == 0) {
            throw new IllegalArgumentException(PROPERTY + " must be 0 or at least 1 millisecond");
        }
        if (idleInTransactionTimeout.toMillis() > MAX_IDLE_IN_TRANSACTION_TIMEOUT_MILLIS) {
            throw new IllegalArgumentException(
                    PROPERTY + " must not exceed " + MAX_IDLE_IN_TRANSACTION_TIMEOUT_MILLIS + " milliseconds");
        }
    }
}
