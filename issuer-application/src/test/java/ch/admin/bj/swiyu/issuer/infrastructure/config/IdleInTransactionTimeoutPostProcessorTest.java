package ch.admin.bj.swiyu.issuer.infrastructure.config;

import com.zaxxer.hikari.HikariDataSource;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class IdleInTransactionTimeoutPostProcessorTest {

    @SuppressWarnings("unchecked")
    private final ObjectProvider<DatabaseSessionProperties> propertiesProvider = mock(ObjectProvider.class);
    private final IdleInTransactionTimeoutPostProcessor postProcessor =
            new IdleInTransactionTimeoutPostProcessor(propertiesProvider);
    // The pool is created lazily on the first connection request, so no database is needed here
    private final HikariDataSource dataSource = new HikariDataSource();

    @AfterEach
    void tearDown() {
        dataSource.close();
    }

    @Test
    void postProcessAfterInitialization_noInitSqlConfigured_setsTimeoutInMilliseconds() {
        givenTimeout(Duration.ofSeconds(120));

        var result = postProcessor.postProcessAfterInitialization(dataSource, "dataSource");

        assertThat(result).isSameAs(dataSource);
        assertThat(dataSource.getConnectionInitSql()).isEqualTo("SET idle_in_transaction_session_timeout = 120000");
    }

    @Test
    void postProcessAfterInitialization_operatorInitSqlConfigured_runsItAfterTimeout() {
        givenTimeout(Duration.ofSeconds(15));
        dataSource.setConnectionInitSql("SET idle_in_transaction_session_timeout = '30s'");

        postProcessor.postProcessAfterInitialization(dataSource, "dataSource");

        // The operator's statement comes last and therefore still wins
        assertThat(dataSource.getConnectionInitSql()).isEqualTo(
                "SET idle_in_transaction_session_timeout = 15000; SET idle_in_transaction_session_timeout = '30s'");
    }

    @Test
    void postProcessAfterInitialization_timeoutDisabled_setsZero() {
        givenTimeout(Duration.ZERO);
        dataSource.setConnectionInitSql("  ");

        postProcessor.postProcessAfterInitialization(dataSource, "dataSource");

        assertThat(dataSource.getConnectionInitSql()).isEqualTo("SET idle_in_transaction_session_timeout = 0");
    }

    @Test
    void postProcessAfterInitialization_otherBean_isReturnedUnchanged() {
        var bean = new Object();

        assertThat(postProcessor.postProcessAfterInitialization(bean, "other")).isSameAs(bean);
        verifyNoInteractions(propertiesProvider);
    }

    private void givenTimeout(Duration timeout) {
        when(propertiesProvider.getObject()).thenReturn(new DatabaseSessionProperties(timeout));
    }
}
