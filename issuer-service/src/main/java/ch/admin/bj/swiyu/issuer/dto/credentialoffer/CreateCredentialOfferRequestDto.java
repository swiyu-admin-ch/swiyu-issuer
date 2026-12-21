package ch.admin.bj.swiyu.issuer.dto.credentialoffer;

import ch.admin.bj.swiyu.issuer.common.date.CustomInstantDeserializer;
import ch.admin.bj.swiyu.issuer.dto.common.ConfigurationOverrideDto;
import com.fasterxml.jackson.annotation.JsonProperty;
import io.swagger.v3.oas.annotations.media.ArraySchema;
import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.annotation.Nullable;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotEmpty;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import tools.jackson.databind.annotation.JsonDeserialize;

import java.time.Instant;
import java.util.LinkedList;
import java.util.List;

@Data
@Builder
@AllArgsConstructor
@NoArgsConstructor
@Schema(name = "CreateCredentialOfferRequest", description = "Initial credential creation request to start the offering process.")
public class CreateCredentialOfferRequestDto {

    /**
     * ID as in credential metadata
     **/
    @NotEmpty(message = "'metadata_credential_supported_id' cannot be empty")
    @JsonProperty(value = "metadata_credential_supported_id")
    @ArraySchema(arraySchema = @Schema(description = "ID linking the offer to the issuer metadata.", example = "[\"myIssuerMetadataCredentialSupportedId\"]"))
    private List<String> metadataCredentialSupportedId;

    /**
     * Data to be used in VC
     **/
    @JsonProperty(value = "credential_subject_data")
    @Schema(
            additionalProperties = Schema.AdditionalPropertiesValue.TRUE,
            description = """
                        The user data to be written in the verifiable credential. Can be a json object or a JWT.
                        credentialSubjectData": {"lastName": "Example","firstName": "Edward"}
                        When using data integrity JWT the value are as claims inside the JWT.
                        "credentialSubjectData": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJsYXN0TmFtZSI6IkV4YW1wbGUiLCJmaXJzdE5hbWUiOiJFZHdhcmQiLCJkYXRlT2ZCaXJ0aCI6IjEuMS4xOTcwIn0.2VMjj1RpJ7jUjn1SJHDwwzqx3kygn88UxSsG5j1uXG8"
                    """,
            example = """
                    {
                        "lastName": "Example",
                        "firstName": "Edward"
                    }
                    """)
    private Object credentialSubjectData;

    @JsonProperty(value = "credential_metadata")
    @Valid
    @Schema(description = """
            Various metadata to be used for credential creation.
            """,
            example = """
                    {
                        "deferred": false
                    }
                    """)
    private CredentialOfferMetadataDto credentialMetadata;

    /**
     * Validitiy how long the offer should be usable.
     **/
    @JsonProperty(value = "offer_validity_seconds")
    @Schema(description = "how long the offer should be usable in seconds. Example is 1 Day.", example = "86400")
    private int offerValiditySeconds;

    @JsonProperty(value = "deferred_offer_validity_seconds")
    @Schema(description = "how long the offer should be valid after it reached the deferred state in seconds. Example is 7 Days.", example = "604800")
    private int deferredOfferValiditySeconds;

    /**
     * <a href="https://www.w3.org/TR/xmlschema11-2/#dateTimeStamp">XMLSchema
     * dateTimeStamp</a>
     * eg. 2010-01-01T19:23:24.132Z
     **/
    @JsonDeserialize(using = CustomInstantDeserializer.class)
    @JsonProperty(value = "credential_valid_until")
    @Schema(description = "Setting for until when the VC shall be valid. XMLSchema dateTimeStamp https://www.w3.org/TR/xmlschema11-2/#dateTimeStamp", example = "2010-01-01T19:23:24Z")
    private Instant credentialValidUntil;

    /**
     * <a href="https://www.w3.org/TR/xmlschema11-2/#dateTimeStamp">XMLSchema
     * dateTimeStamp</a>
     * eg. 2010-01-01T19:23:24.123Z
     **/
    @JsonDeserialize(using = CustomInstantDeserializer.class)
    @JsonProperty(value = "credential_valid_from")
    @Schema(description = "Setting for from when the VC shall be valid. XMLSchema dateTimeStamp https://www.w3.org/TR/xmlschema11-2/#dateTimeStamp", example = "2010-01-01T18:23:24Z")
    private Instant credentialValidFrom;

    /**
     * URIs of the status lists to be used with the credential
     */
    @JsonProperty(value = "status_lists")
    @ArraySchema(arraySchema = @Schema(description = "List of URIs of the status lists to be used with the credential. Status Lists must be initialized. Can provide multiple status lists to have multiple status sources.", example = "[\"https://example-status-registry-uri/api/v1/statuslist/05d2e09f-21dc-4699-878f-89a8a2222c67.jwt\"]"))
    private List<String> statusLists;
    @Schema(description = "Optional Parameter to override configured parameters, such as the DID used or the HSM key used in singing the request object")
    @Valid
    @Nullable
    @JsonProperty("configuration_override")
    private ConfigurationOverrideDto configurationOverride;


    @Schema(description = "[EXPERIMENTAL] Optional parameter to enable and configure transaction code as a second factor. Note that the description will be part of the QR-Code and should be kept short as possible",
            example = """
                    {
                        "use_tx_code": "true",
                        "description": "Code sent by SMS to +41 000 000 00 00",
                        "length": 6,
                        "input_mode": "numeric"
                    }
                    """
    )
    @Valid
    @Nullable
    @JsonProperty("tx_code_config")
    private TransactionCodeConfigDto transactionCodeConfig;

    public List<String> getStatusLists() {
        if (statusLists == null) {
            return new LinkedList<>();
        }
        return statusLists;
    }

}