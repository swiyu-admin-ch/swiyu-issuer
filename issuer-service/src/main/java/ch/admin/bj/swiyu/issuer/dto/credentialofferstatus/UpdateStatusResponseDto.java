package ch.admin.bj.swiyu.issuer.dto.credentialofferstatus;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;
import java.util.UUID;

@Data
@Builder
@AllArgsConstructor
@NoArgsConstructor
@Schema(name = "UpdateStatusResponse")
public class UpdateStatusResponseDto {

    private UUID id;

    @JsonProperty("status")
    private CredentialStatusTypeDto credentialStatus;

    @JsonProperty("status_lists")
    @Schema(description = "Status lists whose entries were changed by this status update.")
    private List<UUID> statusLists;

    /**
     * Only set when the status change has been committed but at least one changed status list could not be published
     * to the status registry yet (the response is then sent with HTTP 202).
     */
    @JsonProperty("publication_pending")
    @JsonInclude(JsonInclude.Include.NON_NULL)
    @Schema(description = """
            Only present (and true) if the status change has been saved, but at least one changed status list could \
            not be published to the status registry yet. The response then has HTTP status 202. The publication is \
            retried automatically; until it succeeds, verifiers still see the previous status.""")
    private Boolean publicationPending;
}