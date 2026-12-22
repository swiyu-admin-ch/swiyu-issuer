package ch.admin.bj.swiyu.issuer.migration;

import ch.admin.bj.swiyu.issuer.PostgreSQLContainerInitializer;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.boot.jdbc.test.autoconfigure.AutoConfigureTestDatabase;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.TestPropertySource;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import javax.sql.DataSource;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

/**
 * Verifies migration 1.9.1, which adds indexes for the columns used to look up credential offers and
 * credential management entries (pre-authorized code, management id, access token, refresh token and
 * metadata tenant id).
 * <p>
 * Without these indexes every lookup is a sequential scan and latency grows with the table size.
 * The migration must also succeed when an operator has already created one of the indexes manually.
 * <p>
 * Runs without the default test transaction, because Flyway migrates on its own connection and would otherwise
 * wait for the uncommitted schema creation of the test. The context is closed after the class, so that its
 * connection pool does not keep database connections open for the remaining tests.
 */
@DataJpaTest
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@ContextConfiguration(initializers = PostgreSQLContainerInitializer.class)
@TestPropertySource(properties = {
        "spring.jpa.hibernate.ddl-auto=none"
})
@Transactional(propagation = Propagation.NOT_SUPPORTED)
@DirtiesContext
class LookupIndexMigrationIT {

    private static final String SCHEMA = "test_lookup_indexes";
    private static final String PRE_MIGRATION_TARGET = "1.8.0";

    private static final Map<String, String> EXPECTED_INDEXES = Map.of(
            "idx_credential_offer_pre_authorized_code", "credential_offer (pre_authorized_code)",
            "idx_credential_offer_credential_management_id", "credential_offer (credential_management_id)",
            "idx_credential_management_access_token", "credential_management (access_token)",
            "idx_credential_management_refresh_token", "credential_management (refresh_token)",
            "idx_credential_management_metadata_tenant_id", "credential_management (metadata_tenant_id)"
    );

    @Autowired
    DataSource dataSource;

    @Autowired
    JdbcTemplate jdbcTemplate;

    @BeforeEach
    void resetSchema() {
        jdbcTemplate.execute("CREATE SCHEMA IF NOT EXISTS " + SCHEMA);
        flyway(null).clean();
    }

    /**
     * Given a schema migrated to the latest version, all lookup indexes exist on the expected columns.
     */
    @Test
    void givenLatestSchema_whenListingIndexes_thenAllLookupIndexesExist() {
        flyway(null).migrate();

        assertLookupIndexesExist();
    }

    /**
     * Given an installation where an operator already created one of the indexes by hand, the migration
     * still succeeds and all lookup indexes exist afterwards.
     */
    @Test
    void givenManuallyCreatedIndex_whenMigrating_thenMigrationSucceeds() {
        flyway(PRE_MIGRATION_TARGET).migrate();
        jdbcTemplate.execute("CREATE INDEX idx_credential_management_access_token ON "
                + SCHEMA + ".credential_management (access_token)");

        assertThatCode(() -> flyway(null).migrate()).doesNotThrowAnyException();

        assertLookupIndexesExist();
    }

    private void assertLookupIndexesExist() {
        List<Map<String, Object>> indexes = jdbcTemplate.queryForList(
                "SELECT indexname, indexdef FROM pg_indexes WHERE schemaname = ? AND indexname LIKE 'idx_credential_%'",
                SCHEMA);

        assertThat(indexes)
                .extracting(row -> (String) row.get("indexname"))
                .containsAll(EXPECTED_INDEXES.keySet());

        EXPECTED_INDEXES.forEach((name, tableAndColumn) -> assertThat(indexes)
                .filteredOn(row -> name.equals(row.get("indexname")))
                .singleElement()
                .extracting(row -> (String) row.get("indexdef"))
                .asString()
                .contains(SCHEMA + "." + tableAndColumn.replace(" (", " USING btree (")));
    }

    private Flyway flyway(String target) {
        var configuration = Flyway.configure()
                .dataSource(dataSource)
                .schemas(SCHEMA)
                .defaultSchema(SCHEMA)
                .locations("classpath:db/migration/common", "classpath:db/migration/postgres")
                .cleanDisabled(false);
        if (target != null) {
            configuration.target(target);
        }
        return configuration.load();
    }
}
