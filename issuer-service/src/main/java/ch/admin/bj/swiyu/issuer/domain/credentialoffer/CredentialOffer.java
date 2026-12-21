package ch.admin.bj.swiyu.issuer.domain.credentialoffer;

import ch.admin.bj.swiyu.issuer.common.config.ApplicationProperties;
import ch.admin.bj.swiyu.issuer.common.exception.BadRequestException;
import ch.admin.bj.swiyu.issuer.domain.AuditMetadata;
import ch.admin.bj.swiyu.issuer.domain.openid.credentialrequest.CredentialRequestClass;
import jakarta.persistence.*;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import lombok.*;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;

import java.time.Instant;
import java.util.*;

import static ch.admin.bj.swiyu.issuer.domain.credentialoffer.CredentialOfferStatusType.getExpirableStates;
import static java.util.Objects.nonNull;

/**
 * Representation of a single offer and the vc which was created using that
 * offer.
 * This object serves as a link between the business issuer and the issued
 * verifiable credential (vc).
 */
@Entity
@Getter
@Setter
@Builder
@Slf4j
@NoArgsConstructor(access = AccessLevel.PROTECTED) // JPA
@AllArgsConstructor // test data
@EntityListeners(AuditingEntityListener.class)
@Table(name = "credential_offer")
public class CredentialOffer {

    @Embedded
    @Valid
    private final AuditMetadata auditMetadata = new AuditMetadata();

    @Id
    @Builder.Default
    private UUID id = UUID.randomUUID(); // Generate the ID manually

    /**
     * internal Credential status, includes status before issuing the VC,
     * which can not be covered by the status list
     */
    @Enumerated(EnumType.STRING)
    @Setter(AccessLevel.NONE) //
    private CredentialOfferStatusType credentialStatus;

    /**
     * ID String referencing the entry in the issuer metadata of the signer
     */
    @JdbcTypeCode(SqlTypes.JSON)
    private List<String> metadataCredentialSupportedId;

    /**
     * the Credential Subject Data. Has the shape for unprotected data
     *
     * <pre>
     * <code>
     * {
     *     "data": vc data json
     * }
     * </code>
     * </pre>
     * <p>
     * For data integrity protected data uses the shape
     *
     * <pre>
     * <code>
     * {
     *     "data": jwt encoded vc data string,
     *     "data_integrity": "jwt"
     * }
     * </code>
     * </pre>
     */
    @JdbcTypeCode(SqlTypes.JSON)
    private Map<String, Object> offerData;

    /**
     * VC Type specific metadata which is dynamically provisioned.
     * For example vct_metadata_uri for SD-JWT VC.
     */
    @JdbcTypeCode(SqlTypes.JSON)
    private CredentialOfferMetadata credentialMetadata;

    /**
     * Value used for the deferred flow to get the credential
     */
    private UUID transactionId;

    /**
     * TenantId from the metadata where the credential offer was created
     * Used to sign the metadata with the correct key
     */
    @Deprecated(since = "2026-02-05 - EIDOMNI-634 Moving tenant_id to credentialManagement")
    private UUID metadataTenantId;

    /**
     * Value used for the store the public key from the holder received in the deferred flow
     */
    @Column(name = "holder_jwks")
    private List<String> holderJWKs;

    /**
     * Value used for the store the public key from the holder received in the deferred flow
     */
    @Column(name = "key_attestations")
    private List<String> keyAttestations;

    /**
     * Value used to store client agent infos for the deferred flow
     */
    @JdbcTypeCode(SqlTypes.JSON)
    private ClientAgentInfo clientAgentInfo;

    /**
     * Value used to get the token for grant-type:pre-authorized_code
     */
    private UUID preAuthorizedCode;

    /**
     * Optional Transaction Code the wallet needs to provide alongside the pre-authroized_code
     */
    @Column(name = "tx_code")
    private String txCode;

    /**
     * Number of retries the wallet attempted to provide the correct tx_code
     */
    @Column(name = "tx_code_retries")
    private int txCodeRetries;

    /**
     * Description with reminder for the wallet to display to the holder where to find the tx_code.
     * eg: Sent by SMS
     */
    @Column(name = "tx_code_description")
    private String txCodeDescription;

    /**
     * Input character set the wallet should use when entering the tx_code.
     * Possible values are {@code numeric} (only digits) and {@code text} (any characters).
     * Set by the service layer when a transaction code is used.
     */
    @Column(name = "tx_code_input_mode")
    private String txCodeInputMode;

    /**
     * Timestamp after which the credential offer or the deferred credential offer will be regarded as expired.
     */
    private Long offerExpirationTimestamp;

    private Integer deferredOfferValiditySeconds;

    private Instant credentialValidFrom;

    private Instant credentialValidUntil;

    /**
     * This claim is contained in the response if the Credential Issuer was unable to immediately issue the Credential.
     * Is removed after the Credential has been obtained by the Wallet
     */
    @JdbcTypeCode(SqlTypes.JSON)
    private CredentialRequestClass credentialRequest;

    /**
     * Overrides for a single status list's configuration normally injected via application properties
     */
    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "configuration_override", columnDefinition = "jsonb")
    private ConfigurationOverride configurationOverride;

    /**
     * Reference to Credential Management entry
     */
    @ManyToOne
    @JoinColumn(name = "credential_management_id", nullable = false)
    private CredentialManagement credentialManagement;

    /**
     * List of Hashes / Json Web Signatures, allowing a minimal tracing possibility in case of VC misuse
     */
    @Column(name = "vc_hashes")
    private List<String> vcHashes;

    /**
     * Read the offer data depending on input type and add it to offer
     *
     * @param offerData  can be string or map -> other will throw exception
     * @param isDeferred indicates if the offer is for deferred flow, which allows empty offer data
     * @return offerdata map
     */
    public static Map<String, Object> readOfferData(Object offerData, Boolean isDeferred) {
        if (offerData instanceof String string) {
            return readOfferDataJWTDataIntegrityProtected(string);
        } else if (offerData instanceof Map<?, ?>) {
            return readOfferDataMap((Map<?, ?>) offerData);
        } else if (Boolean.TRUE.equals(isDeferred)) {
            return Map.of(); // Deferred flow does not require offer data in an initial stage
        } else {
            throw new BadRequestException(String.format("Unsupported OfferData %s", offerData));
        }
    }

    /**
     * Bring the Data Integrity Protected Offer Data into the standardized offer data form for later processing
     */
    public static Map<String, Object> readOfferDataJWTDataIntegrityProtected(String offerData) {
        var metadata = new LinkedHashMap<String, Object>();

        metadata.put("data", offerData);
        metadata.put("data_integrity", "jwt");

        return metadata;
    }

    /**
     * Bring the credential subject data into the standardized offer data form for later processing
     */
    public static Map<String, Object> readOfferDataMap(Map<?, ?> offerData) {
        var metadata = new LinkedHashMap<String, Object>();

        var mapper = new ObjectMapper();
        try {
            metadata.put("data", mapper.writeValueAsString(offerData));
            return metadata;
        } catch (JacksonException e) {
            throw new BadRequestException(String.format("Unsupported OfferData %s", offerData));
        }
    }

    public boolean hasExpirationTimeStampPassed() {
        return this.offerExpirationTimestamp != null &&
                Instant.now().isAfter(Instant.ofEpochSecond(this.offerExpirationTimestamp));
    }

    /**
     * Checks whether the offer has an expiration timestamp in the past that still needs to be processed.
     *
     * @return {@code true} if the offer is not terminated and its expiration timestamp has passed
     */
    public boolean hasUnprocessedExpiration() {
        return getExpirableStates().contains(this.getCredentialStatus()) && hasExpirationTimeStampPassed();
    }

    public void initializeDeferredState(UUID transactionId,
                                        CredentialRequestClass credentialRequest,
                                        List<String> holderPublicKey,
                                        List<String> keyAttestationJWTs,
                                        ClientAgentInfo clientAgentInfo,
                                        ApplicationProperties applicationProperties) {

        var expiration = Instant.now().plusSeconds(nonNull(deferredOfferValiditySeconds) && deferredOfferValiditySeconds > 0
                ? deferredOfferValiditySeconds
                : applicationProperties.getDeferredOfferValiditySeconds());

        this.credentialRequest = credentialRequest;
        this.transactionId = transactionId;
        this.holderJWKs = !holderPublicKey.isEmpty() ? holderPublicKey : null;
        this.clientAgentInfo = clientAgentInfo;
        this.keyAttestations = keyAttestationJWTs;

        // update expiration for deferred flow
        this.offerExpirationTimestamp = expiration.getEpochSecond();

        log.info("Deferred credential response for offer {}. Management ID is {}, offer ID is {} and status is {}. ",
                this.getMetadataCredentialSupportedId(), this.getCredentialManagement().getId(), this.getId(), this.getCredentialStatus());
    }

    public boolean isDeferredOffer() {
        return credentialMetadata != null && Boolean.TRUE.equals(credentialMetadata.deferred());
    }

    public boolean isProcessableOffer() {
        return this.getCredentialStatus().isProcessable();
    }

    /**
     * Checks whether the offer is ready to be issued immediately.
     *
     * @return {@code true} if the offer status is {@link CredentialOfferStatusType#READY}
     */
    public boolean isReadyOffer() {
        return getCredentialStatus() == CredentialOfferStatusType.READY;
    }

    /**
     * Checks whether the offer has reached a terminal state ({@link CredentialOfferStatusType#EXPIRED},
     * {@link CredentialOfferStatusType#CANCELLED} or {@link CredentialOfferStatusType#ISSUED}) and can no longer
     * be processed.
     *
     * @return {@code true} if the offer status is a terminal state
     */
    public boolean isTerminatedOffer() {
        return this.getCredentialStatus().isTerminalState();
    }

    @NotNull
    public ConfigurationOverride getConfigurationOverride() {
        return Objects.requireNonNullElseGet(this.configurationOverride, () -> new ConfigurationOverride(null, null, null, null));
    }

    public void invalidateOfferData() {
        this.offerData = null;
        this.credentialRequest = null;
        this.holderJWKs = null;
        this.clientAgentInfo = null;
        this.keyAttestations = null;
        this.offerExpirationTimestamp = 0L;
    }

    /**
     * Sets the status of this credential offer entity.
     * <p>
     * <b>Intended for use by {@link CredentialStateMachine} only.</b>
     * Do not use outside the state machine context to ensure correct state transitions.
     *
     * @param credentialOfferStatus the new status to set
     */
    void setCredentialOfferStatus(CredentialOfferStatusType credentialOfferStatus) {
        this.credentialStatus = credentialOfferStatus;
    }

    /**
     * Sets the status of this credential offer entity.
     * <p>
     * <b>Intended for test usage only.</b>
     * Do not use in production code.
     * Always use the state machine to change states!
     *
     * @param credentialOfferStatus the new status to set
     */
    public void setCredentialOfferStatusJustForTestUsage(CredentialOfferStatusType credentialOfferStatus) {
        this.credentialStatus = credentialOfferStatus;
    }

    public UUID getOrGenerateTransactionId() {
        UUID transactionId = Optional.ofNullable(getTransactionId()).orElse(UUID.randomUUID());
        setTransactionId(transactionId);
        return transactionId;
    }

    public boolean requiresTransactionCode() {
        return StringUtils.isNotEmpty(txCode);
    }

    public void incrementTxCodeRetries() {
        txCodeRetries++;
    }
}