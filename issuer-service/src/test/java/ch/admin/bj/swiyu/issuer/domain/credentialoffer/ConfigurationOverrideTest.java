package ch.admin.bj.swiyu.issuer.domain.credentialoffer;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.ObjectMapper;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class ConfigurationOverrideTest {

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"  ", "\t"})
    void hasKeyIdAndKeyPin_withNullOrBlank_returnsFalse(String value) {
        var override = new ConfigurationOverride(null, null, value, value);

        assertThat(override.hasKeyId()).isFalse();
        assertThat(override.hasKeyPin()).isFalse();
    }

    @Test
    void hasKeyIdAndKeyPin_withValue_returnsTrue() {
        var override = new ConfigurationOverride(null, null, "key-id", "key-pin");

        assertThat(override.hasKeyId()).isTrue();
        assertThat(override.hasKeyPin()).isTrue();
    }

    @Test
    void serialization_containsOnlyRecordComponents() throws Exception {
        var objectMapper = new ObjectMapper();
        var override = new ConfigurationOverride("did:example:issuer", "did:example:issuer#key-1", "key-id", "key-pin");

        var json = objectMapper.writeValueAsString(override);
        @SuppressWarnings("unchecked")
        Map<String, Object> fields = objectMapper.readValue(json, Map.class);

        assertThat(fields.keySet()).containsExactlyInAnyOrder("issuerDid", "verificationMethod", "keyId", "keyPin");
        assertThat(objectMapper.readValue(json, ConfigurationOverride.class)).isEqualTo(override);
    }
}
