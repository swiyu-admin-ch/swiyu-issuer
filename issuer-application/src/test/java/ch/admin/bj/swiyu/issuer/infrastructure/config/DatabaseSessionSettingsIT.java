package ch.admin.bj.swiyu.issuer.infrastructure.config;

import ch.admin.bj.swiyu.issuer.PostgreSQLContainerInitializer;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.TestPropertySource;
import org.testcontainers.junit.jupiter.Testcontainers;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Verifies that {@code idle_in_transaction_session_timeout} is active on the pooled PostgreSQL connections, so that
 * PostgreSQL ends the session of a frozen instance and releases its row locks.
 * <p>
 * A non-default timeout and an operator-provided connection init SQL are configured, to check that the configured
 * value is used and that the operator's statement still runs. Several connections are held at the same time, so that
 * more than one physical connection of the pool is checked. The context is closed afterwards, as no other test
 * shares this configuration and its pool would otherwise keep connections open.
 */
@SpringBootTest
@Testcontainers
@ActiveProfiles("test")
@ContextConfiguration(initializers = PostgreSQLContainerInitializer.class)
@TestPropertySource(properties = {
        "application.database.idle-in-transaction-timeout=15s",
        "spring.datasource.hikari.connection-init-sql=SET statement_timeout = '42s'"
})
@DirtiesContext
class DatabaseSessionSettingsIT {

    private static final int CONNECTIONS_TO_CHECK = 3;

    @Autowired
    private DataSource dataSource;

    @Test
    void givenTimeoutAndOperatorInitSql_whenBorrowingPooledConnections_thenBothSettingsAreActive() throws SQLException {
        List<Connection> connections = new ArrayList<>();
        try {
            for (int i = 0; i < CONNECTIONS_TO_CHECK; i++) {
                connections.add(dataSource.getConnection());
            }
            for (var connection : connections) {
                assertThat(show(connection, "idle_in_transaction_session_timeout")).isEqualTo("15s");
                assertThat(show(connection, "statement_timeout")).isEqualTo("42s");
            }
        } finally {
            for (var connection : connections) {
                connection.close();
            }
        }
    }

    private static String show(Connection connection, String setting) throws SQLException {
        try (var statement = connection.createStatement();
             var resultSet = statement.executeQuery("SHOW " + setting)) {
            assertThat(resultSet.next()).isTrue();
            return resultSet.getString(1);
        }
    }
}
