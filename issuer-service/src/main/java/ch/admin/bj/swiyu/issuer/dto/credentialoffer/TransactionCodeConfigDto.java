package ch.admin.bj.swiyu.issuer.dto.credentialoffer;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * Configuration to enable and change behaviour of the transaction code
 *
 * <p>The no-args constructor is declared as the
 * properties-based creator otherwise Jackson would detect the all-args constructor required by the builder
 * as properties-based creator and bypass those initializers.</p>
 */
@Data
@Builder
@AllArgsConstructor
@NoArgsConstructor(onConstructor_ = @JsonCreator(mode = JsonCreator.Mode.PROPERTIES))
@Schema(name = "TransactionCodeConfig", description = "Configuration for transaction code.")
public class TransactionCodeConfigDto {
    /**
     * Allowed value of {@link #inputMode} for transaction codes consisting of digits only.
     */
    public static final String INPUT_MODE_NUMERIC = "numeric";

    /**
     * Allowed value of {@link #inputMode} for transaction codes consisting of any characters.
     */
    public static final String INPUT_MODE_TEXT = "text";

    /**
     * Maximum supported length of a transaction code. Numeric codes are generated using
     * {@code long} arithmetic, which supports at most 18 decimal digits (10^18 fits into
     * a {@code long}, 10^19 does not). The same limit is applied to text codes.
     */
    public static final int MAX_LENGTH = 18;

    @JsonProperty("use_tx_code")
    @Schema(description = "Flag indicating if tx_code should be used. By default false.", defaultValue = "false")
    @Builder.Default
    private boolean useTransactionCode = false;

    @JsonProperty("description")
    @Schema(description = """
            String containing guidance for the Holder of the Wallet on how to obtain the Transaction Code. \
            Must not exceed 300 characters.""",
            maxLength = 300)
    @Size(max = 300, message = "The description must not exceed 300 characters")
    private String description;

    @JsonProperty("length")
    @Schema(description = """
            Integer specifying the length of the Transaction Code. \
            Must be at least 1 and at most 18 characters.""",
            defaultValue = "6", minimum = "1", maximum = "18")
    @Min(value = 1, message = "The length must be at least 1")
    @Max(value = MAX_LENGTH,
            message = "The length cannot exceed {value} for transaction codes")
    @Builder.Default
    private int length = 6;

    @JsonProperty("input_mode")
    @Schema(description = """
            String specifying the input character set of the Transaction Code. \
            Possible values are `numeric` (only digits) and `text` (any characters).""",
            defaultValue = INPUT_MODE_NUMERIC, allowableValues = {INPUT_MODE_NUMERIC, INPUT_MODE_TEXT})
    @Pattern(regexp = INPUT_MODE_NUMERIC + "|" + INPUT_MODE_TEXT,
            message = "The input_mode must be either 'numeric' or 'text'")
    @Builder.Default
    private String inputMode = INPUT_MODE_NUMERIC;
}
