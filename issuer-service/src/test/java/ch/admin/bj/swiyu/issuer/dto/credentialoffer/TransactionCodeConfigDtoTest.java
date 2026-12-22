package ch.admin.bj.swiyu.issuer.dto.credentialoffer;

import jakarta.validation.Validation;
import jakarta.validation.ValidatorFactory;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.cfg.ConstructorDetector;
import tools.jackson.databind.json.JsonMapper;

import java.util.stream.Stream;

import static ch.admin.bj.swiyu.issuer.dto.credentialoffer.TransactionCodeConfigDto.INPUT_MODE_NUMERIC;
import static ch.admin.bj.swiyu.issuer.dto.credentialoffer.TransactionCodeConfigDto.INPUT_MODE_TEXT;
import static org.assertj.core.api.Assertions.assertThat;

class TransactionCodeConfigDtoTest {

    private static final String REQUEST_WITHOUT_TX_CODE_LENGTH = """
            {
                "tx_code_config": {
                    "use_tx_code": true
                }
            }
            """;

    private static Stream<Arguments> mappers() {
        return Stream.of(
                Arguments.of("default detector", jsonMapper().build()),
                Arguments.of("properties-based detector",
                        jsonMapper().constructorDetector(ConstructorDetector.USE_PROPERTIES_BASED).build())
        );
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("mappers")
    void deserialization_shouldApplyDefaultLength_whenLengthIsOmitted(String configuration, JsonMapper mapper) {
        var request = mapper.readValue(REQUEST_WITHOUT_TX_CODE_LENGTH, CreateCredentialOfferRequestDto.class);

        assertThat(request.getTransactionCodeConfig()).isNotNull();
        assertThat(request.getTransactionCodeConfig().isUseTransactionCode())
                .as("use_tx_code must be taken from the payload (mapper: %s)", configuration)
                .isTrue();
        assertThat(request.getTransactionCodeConfig().getLength())
                .as("length must default to 6 when omitted (mapper: %s)", configuration)
                .isEqualTo(6);
        assertThat(request.getTransactionCodeConfig().getInputMode())
                .as("input_mode must default to numeric when omitted (mapper: %s)", configuration)
                .isEqualTo(INPUT_MODE_NUMERIC);
        assertThat(request.getTransactionCodeConfig().getDescription()).isNull();
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("mappers")
    void deserialization_shouldApplyDefaultFlag_whenUseTxCodeIsOmitted(String configuration, JsonMapper mapper) {
        var request = mapper.readValue("{\"tx_code_config\": {}}", CreateCredentialOfferRequestDto.class);

        assertThat(request.getTransactionCodeConfig().isUseTransactionCode())
                .as("use_tx_code must default to false when omitted (mapper: %s)", configuration)
                .isFalse();
        assertThat(request.getTransactionCodeConfig().getLength())
                .as("length must default to 6 when omitted (mapper: %s)", configuration)
                .isEqualTo(6);
        assertThat(request.getTransactionCodeConfig().getInputMode())
                .as("input_mode must default to numeric when omitted (mapper: %s)", configuration)
                .isEqualTo(INPUT_MODE_NUMERIC);
    }

    @Test
    void deserialization_shouldKeepProvidedValues() {
        var mapper = JsonMapper.builder().constructorDetector(ConstructorDetector.USE_PROPERTIES_BASED).build();
        var request = mapper.readValue("""
                {"tx_code_config": {"use_tx_code": true, "description": "Sent by SMS", "length": 4, "input_mode": "text"}}
                """, CreateCredentialOfferRequestDto.class);

        assertThat(request.getTransactionCodeConfig().isUseTransactionCode()).isTrue();
        assertThat(request.getTransactionCodeConfig().getDescription()).isEqualTo("Sent by SMS");
        assertThat(request.getTransactionCodeConfig().getLength()).isEqualTo(4);
        assertThat(request.getTransactionCodeConfig().getInputMode()).isEqualTo(INPUT_MODE_TEXT);
    }

    @ParameterizedTest
    @ValueSource(strings = {INPUT_MODE_NUMERIC, INPUT_MODE_TEXT})
    void validation_shouldAcceptSupportedInputModes(String inputMode) {
        try (ValidatorFactory factory = Validation.buildDefaultValidatorFactory()) {
            var config = TransactionCodeConfigDto.builder()
                    .useTransactionCode(true)
                    .inputMode(inputMode)
                    .build();

            assertThat(factory.getValidator().validate(config))
                    .as("input_mode '%s' must be accepted", inputMode)
                    .isEmpty();
        }
    }

    @Test
    void validation_shouldRejectUnsupportedInputMode() {
        try (ValidatorFactory factory = Validation.buildDefaultValidatorFactory()) {
            var config = TransactionCodeConfigDto.builder()
                    .useTransactionCode(true)
                    .inputMode("alphanumeric")
                    .build();

            assertThat(factory.getValidator().validate(config))
                    .as("input_mode must only allow 'numeric' or 'text'")
                    .isNotEmpty()
                    .allSatisfy(violation -> assertThat(violation.getPropertyPath().toString())
                            .isEqualTo("inputMode"));
        }
    }

    @ParameterizedTest
    @MethodSource("invalidLengths")
    void validation_shouldRejectOutOfRangeLength(String inputMode, int length) {
        try (ValidatorFactory factory = Validation.buildDefaultValidatorFactory()) {
            var config = TransactionCodeConfigDto.builder()
                    .useTransactionCode(true)
                    .inputMode(inputMode)
                    .length(length)
                    .build();

            assertThat(factory.getValidator().validate(config))
                    .as("length %d for input_mode '%s' must be rejected with a single violation", length, inputMode)
                    .hasSize(1)
                    .allSatisfy(violation -> assertThat(violation.getPropertyPath().toString())
                            .isEqualTo("length"));
        }
    }

    @ParameterizedTest
    @MethodSource("validLengths")
    void validation_shouldAcceptValidLength(String inputMode, int length) {
        try (ValidatorFactory factory = Validation.buildDefaultValidatorFactory()) {
            var config = TransactionCodeConfigDto.builder()
                    .useTransactionCode(true)
                    .inputMode(inputMode)
                    .length(length)
                    .build();

            assertThat(factory.getValidator().validate(config))
                    .as("length %d for input_mode '%s' must be accepted", length, inputMode)
                    .isEmpty();
        }
    }

    private static Stream<Arguments> validLengths() {
        return Stream.of(
                Arguments.of(INPUT_MODE_NUMERIC, 1),
                Arguments.of(INPUT_MODE_NUMERIC, 6),
                Arguments.of(INPUT_MODE_NUMERIC, 18),
                Arguments.of(INPUT_MODE_TEXT, 1),
                Arguments.of(INPUT_MODE_TEXT, 18)
        );
    }

    @Test
    void validation_shouldRejectNumericLengthAboveLimit_whenInputModeIsMissing() {
        try (ValidatorFactory factory = Validation.buildDefaultValidatorFactory()) {
            var config = TransactionCodeConfigDto.builder()
                    .useTransactionCode(true)
                    .inputMode(null)
                    .length(19)
                    .build();

            assertThat(factory.getValidator().validate(config))
                    .as("missing input_mode falls back to numeric and must respect its length limit")
                    .hasSize(1)
                    .allSatisfy(violation -> assertThat(violation.getPropertyPath().toString())
                            .isEqualTo("length"));
        }
    }

    @Test
    void validation_shouldAcceptDescriptionAtMaxLength() {
        try (ValidatorFactory factory = Validation.buildDefaultValidatorFactory()) {
            var config = TransactionCodeConfigDto.builder()
                    .useTransactionCode(true)
                    .description("a".repeat(300))
                    .build();

            assertThat(factory.getValidator().validate(config))
                    .as("a description of 300 characters must be accepted")
                    .isEmpty();
        }
    }

    @Test
    void validation_shouldRejectDescriptionAboveMaxLength() {
        try (ValidatorFactory factory = Validation.buildDefaultValidatorFactory()) {
            var config = TransactionCodeConfigDto.builder()
                    .useTransactionCode(true)
                    .description("a".repeat(301))
                    .build();

            assertThat(factory.getValidator().validate(config))
                    .as("a description longer than 300 characters must be rejected")
                    .isNotEmpty()
                    .allSatisfy(violation -> {
                        assertThat(violation.getPropertyPath().toString()).isEqualTo("description");
                        assertThat(violation.getMessage())
                                .isEqualTo("The description must not exceed 300 characters");
                    });
        }
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("mappers")
    void validation_shouldRejectNullLengthFromJson(String configuration, JsonMapper mapper) {
        var request = mapper.readValue("""
                {"tx_code_config": {"use_tx_code": true, "length": null, "input_mode": "numeric"}}
                """, CreateCredentialOfferRequestDto.class);

        try (ValidatorFactory factory = Validation.buildDefaultValidatorFactory()) {
            assertThat(factory.getValidator().validate(request))
                    .as("explicit null length must be rejected (mapper: %s)", configuration)
                    .isNotEmpty();
        }
    }

    @Test
    void builder_shouldApplyDefaultLength_whenLengthIsNotSet() {
        var config = TransactionCodeConfigDto.builder().useTransactionCode(true).build();

        assertThat(config.getLength()).isEqualTo(6);
        assertThat(config.getInputMode()).isEqualTo(INPUT_MODE_NUMERIC);
        assertThat(config.isUseTransactionCode()).isTrue();
    }

    private static Stream<Arguments> invalidLengths() {
        return Stream.of(
                Arguments.of(INPUT_MODE_NUMERIC, 0),
                Arguments.of(INPUT_MODE_NUMERIC, -1),
                Arguments.of(INPUT_MODE_NUMERIC, 19),
                Arguments.of(INPUT_MODE_NUMERIC, 20),
                Arguments.of(INPUT_MODE_TEXT, 0),
                Arguments.of(INPUT_MODE_TEXT, -1),
                Arguments.of(INPUT_MODE_TEXT, 19)
        );
    }

    private static JsonMapper.Builder jsonMapper() {
        return JsonMapper.builder()
                .disable(DeserializationFeature.FAIL_ON_NULL_FOR_PRIMITIVES);
    }
}