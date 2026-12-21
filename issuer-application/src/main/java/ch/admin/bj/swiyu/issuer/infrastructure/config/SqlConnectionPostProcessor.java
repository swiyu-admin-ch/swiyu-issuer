package ch.admin.bj.swiyu.issuer.infrastructure.config;

import com.zaxxer.hikari.HikariDataSource;
import jakarta.annotation.Nullable;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.config.BeanPostProcessor;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.time.Duration;

/**
 * Applies the {@link DatabaseSessionProperties} to every connection of the Hikari pool by rewriting the pool's
 * connection init SQL: the session settings are prepended to it, and an init SQL configured by the operator
 * ({@code spring.datasource.hikari.connection-init-sql}) is kept and runs afterwards, so it can still override them.
 * <p>
 * The setting applied is {@code idle_in_transaction_session_timeout}, so that PostgreSQL ends the session of an
 * instance that stays idle inside a transaction, for example because it froze, and releases its row locks. Without
 * it, such locks are held until the connection is closed by other means.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class SqlConnectionPostProcessor implements BeanPostProcessor {

    private final ObjectProvider<DatabaseSessionProperties> databaseSessionProperties;

    /**
     * Prepends the statement that sets {@code idle_in_transaction_session_timeout} to the init SQL configured so far,
     * if any, so that the configured init SQL runs afterwards and can still override the timeout.
     * The timeout is written as a number of milliseconds taken from the validated {@link Duration}, so no
     * configuration text ends up in the statement.
     */
    static String prependIdleInTransactionTimeout(Duration idleInTransactionTimeout,
                                                  @Nullable String configuredInitSql) {
        var timeoutSql = "SET idle_in_transaction_session_timeout = " + idleInTransactionTimeout.toMillis();
        if (!StringUtils.hasText(configuredInitSql)) {
            return timeoutSql;
        }
        return timeoutSql + "; " + configuredInitSql;
    }

    @Override
    public Object postProcessAfterInitialization(Object bean, String beanName) {
        if (bean instanceof HikariDataSource dataSource) {
            var timeout = databaseSessionProperties.getObject().idleInTransactionTimeout();
            dataSource.setConnectionInitSql(prependIdleInTransactionTimeout(timeout, dataSource.getConnectionInitSql()));
            log.info("Database connections of pool {} use idle_in_transaction_session_timeout = {} ms",
                    beanName, timeout.toMillis());
        }
        return bean;
    }
}
