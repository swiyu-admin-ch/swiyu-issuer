package ch.admin.bj.swiyu.issuer.oid4vci.infrastructure.web.controller;

import ch.admin.bj.swiyu.issuer.domain.credentialoffer.CredentialManagement;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.CredentialOffer;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.CredentialOfferStatusType;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.CredentialStatusManagementType;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static ch.admin.bj.swiyu.issuer.dto.oid4vci.OAuthErrorDto.INVALID_GRANT;
import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Verifies that an expired pre-authorized code is rejected and that the expiration transition is persisted.
 */
class OAuthTokenExpirationIT extends AbstractCredentialIT {

    @AfterEach
    void tearDown() {
        cleanDatabase();
    }

    /**
     * An expired offer must be expired in the database before the token request is rejected. Without the
     * no-rollback configuration on the token flow, the rejection would roll the expiration back.
     */
    @Test
    void givenExpiredPreAuthorizedCode_whenTokenRequested_thenOfferIsPersistedAsExpired() throws Exception {
        var preAuthorizedCode = UUID.randomUUID();
        var management = credentialManagementRepository.save(CredentialManagement.builder()
                .id(UUID.randomUUID())
                .accessToken(UUID.randomUUID())
                .credentialManagementStatus(CredentialStatusManagementType.INIT)
                .accessTokenExpirationTimestamp(Instant.now().plusSeconds(120).getEpochSecond())
                .renewalRequestCnt(0)
                .renewalResponseCnt(0)
                .build());
        var offer = credentialOfferRepository.save(CredentialOffer.builder()
                .credentialStatus(CredentialOfferStatusType.OFFERED)
                .metadataCredentialSupportedId(List.of("university_example_sd_jwt"))
                .offerData(Map.of())
                .offerExpirationTimestamp(Instant.now().minusSeconds(10).getEpochSecond())
                .preAuthorizedCode(preAuthorizedCode)
                .credentialManagement(management)
                .build());
        management.addCredentialOffer(offer);
        credentialManagementRepository.save(management);

        mock.perform(post("/oid4vci/api/token")
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("grant_type", "urn:ietf:params:oauth:grant-type:pre-authorized_code")
                        .param("pre-authorized_code", preAuthorizedCode.toString()))
                .andExpect(status().isBadRequest())
                .andExpect(content().string(containsString(INVALID_GRANT.getErrorCode())));

        var updatedOffer = credentialOfferRepository.findById(offer.getId()).orElseThrow();
        assertThat(updatedOffer.getCredentialStatus()).isEqualTo(CredentialOfferStatusType.EXPIRED);
    }
}
