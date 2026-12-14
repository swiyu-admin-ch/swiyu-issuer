package ch.admin.bj.swiyu.issuer.infrastructure.config;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.context.properties.bind.BindException;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.MapConfigurationPropertySource;

import java.time.Duration;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class DatabaseSessionPropertiesTest {

    private static final String PREFIX = "application.database";
    private static final String TIMEOUT_PROPERTY = PREFIX + ".idle-in-transaction-timeout";

    @Test
    void bind_timeoutNotConfigured_defaultsTo120Seconds() {
        assertThat(bind(Map.of()).idleInTransactionTimeout()).isEqualTo(Duration.ofSeconds(120));
    }

    @ParameterizedTest
    @CsvSource({
            "15s, PT15S",
            "2m, PT2M",
            "PT1M30S, PT1M30S",
            "45, PT45S", // plain numbers are seconds
            "500ms, PT0.5S",
            "0, PT0S", // disables the timeout
            "24d, PT576H" // close to the maximum PostgreSQL accepts
    })
    void bind_validTimeout_isAccepted(String value, Duration expected) {
        assertThat(bind(Map.of(TIMEOUT_PROPERTY, value)).idleInTransactionTimeout()).isEqualTo(expected);
    }

    @ParameterizedTest
    @ValueSource(strings = {"-1s", "500us", "25d", "120s'; DROP TABLE callback_event; --"})
    void bind_invalidTimeout_failsAtStartup(String value) {
        var properties = Map.of(TIMEOUT_PROPERTY, value);

        assertThatThrownBy(() -> bind(properties)).isInstanceOf(BindException.class);
    }

    private static DatabaseSessionProperties bind(Map<String, String> properties) {
        return new Binder(new MapConfigurationPropertySource(properties))
                .bindOrCreate(PREFIX, DatabaseSessionProperties.class);
    }
}
