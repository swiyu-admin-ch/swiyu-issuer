package ch.admin.bj.swiyu.issuer.common.config;

import ch.admin.bj.swiyu.issuer.common.exception.ConfigurationException;
import com.nimbusds.jose.jwk.JWKSet;
import jakarta.annotation.Nullable;
import jakarta.annotation.PostConstruct;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import lombok.Data;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.text.ParseException;
import java.time.Duration;
import java.util.List;
import java.util.Map;

@Slf4j
@Validated
@Data
@ConfigurationProperties(prefix = "application")
public class ApplicationProperties {

    @NotNull
    private String externalUrl;

    @NotEmpty
    private String deeplinkSchema;

    @NotNull
    private String issuerId;

    @NotNull
    private Long offerValidity;

    @NotNull
    private Integer deferredOfferValiditySeconds;

    @NotNull
    @Min(value = 5, message = "Minimal deferred offer interval must be at least 5 seconds")
    private Long minDeferredOfferIntervalSeconds;

    /**
     * List of DIDs of Attestation Providers deemed trustworthy for verifying the Key Attestation.
     */
    @NotNull
    private List<String> trustedAttestationProviders;

    /**
     * If set to true the service expects all
     * writing message bodies to be encoded as JWT
     */
    @NotNull
    private boolean enableJwtAuthentication;

    /**
     * Flag to enable the storage of hashes of *each* VC signed by the generic issuer.
     * This is the JWS of the SD-JWT VC
     */
    @NotNull
    private boolean enableVcHashStorage;

    /**
     * If enableJWTAuthentication is set,
     * the JWTs will be checked against the public keys
     * stored in this json web key set.
     * Is expected to be a map with the key "keys"
     * <a href="https://datatracker.ietf.org/doc/html/rfc7517#appendix-A.1">Example
     * how the JWKS is expected</a>
     */
    private String authenticationJwks;

    private JWKSet allowedKeySet;

    @NotNull
    private Map<String, String> templateReplacement;
    @Nullable
    private Map<String, String> vctMetadataFiles;
    @Nullable
    private Map<String, String> jsonSchemaMetadataFiles;
    @Nullable
    private Map<String, String> overlaysCaptureArchitectureMetadataFiles;

    @NotNull
    private long tokenTTL;

    /**
     * Flag Indicating if refresh tokens are used
     */
    @NotNull
    private boolean allowTokenRefresh;
    /**
     * Flag indicating if refresh tokens are changed after use
     */
    @NotNull
    private boolean allowRefreshTokenRotation;

    /**
     * URL of the business issuer renewal API endpoint.
     * If set, the renewal flow is enabled if DPoP is enforced as well.
     */
    private String businessIssuerRenewalApiEndpoint;

    @Nullable
    private String businessIssuerRenewalApiKeyHeader;
    @Nullable
    private String businessIssuerRenewalApiKeyValue;

    /**
     * Enables renewal flow to be triggered by credentials that are in suspended state
     */
    private boolean enableSuspendedRenewal = false;

    /**
     * Allows signing with the default HSM key (HSM_KEY_ID / HSM_KEY_PIN) when a configuration override contains a
     * verification method different from the default one but no key_id, and no configured signing key matches.
     * Only enable this if the verification method of the override references the public key of the default HSM key
     * in the DID document; otherwise the issued JWTs cannot be verified.
     * Defaults to {@code false}.
     */
    private boolean allowDefaultHsmKeyFallback;

    @NotNull
    private int acceptableProofTimeWindowSeconds;
    @NotNull
    private int nonceLifetimeSeconds;
    @NotNull
    private Duration encryptionKeyRotationInterval;
    private boolean encryptionEnforce = true;

    private boolean dpopEnforce;

    private boolean automaticStatusListSynchronizationDisabled;

    @NotEmpty
    private List<String> acceptedRegistryHosts;

    private String dataIntegrityJwks;
    private JWKSet dataIntegrityKeySet;
    private boolean dataIntegrityEnforced;
    private boolean signedMetadataEnabled;

    /**
     * If set to true, Swiss Profile version indications (profile_version) will be enforced where applicable.
     * Default is false to allow a transitional period.
     */
    private boolean swissProfileVersioningEnforcement = false;

    /**
     * Limits the maximum length of compressed JWE ciphertext accepted by the application
     * to avoid excessive memory usage or potential DoS via decompression bombs.
     */
    @NotNull
    @Min(1)
    private Integer maxCompressedCipherTextLength;

    /**
     * Limits the maximum length of the decrypted/decompressed JWE plaintext payload.
     * Acts as an additional defense-in-depth limit against decompression bomb attacks,
     * rejecting oversized payloads before JSON parsing.
     */
    @NotNull
    @Min(1)
    private Integer maxDecompressedPayloadLength;

    /**
     * Limit how many retries a holder has to provide the correct Transaction Code when requesting the token.
     * Note that the total number of attempts a wallet may make is retries + 1 for the initial try
     */
    @NotNull
    @Min(0)
    private Integer txCodeRetries;

    @PostConstruct
    public void init() {
        try {
            if (enableJwtAuthentication) {
                allowedKeySet = JWKSet.parse(authenticationJwks);
            }
            if (StringUtils.isNotBlank(dataIntegrityJwks)) {
                dataIntegrityKeySet = JWKSet.parse(dataIntegrityJwks);
            }
        } catch (ParseException e) {
            log.error("Provided Allow JWKSet can not be parsed! %s".formatted(authenticationJwks));
            throw new ConfigurationException(
                    "Provided Allow JWKSet can not be parsed! %s".formatted(authenticationJwks));
        }
    }

    /**
     * Returns the configured external URL with any trailing slashes removed.
     * Lombok does not generate a getter for this property because this method is defined explicitly.
     *
     * @return the external URL without trailing slashes, or {@code null} if not set
     */
    public String getExternalUrl() {
        return StringUtils.stripEnd(externalUrl, "/");
    }

    public boolean isRenewalFlowEnabled() {
        return this.isDpopEnforce() && StringUtils.isNotBlank(this.getBusinessIssuerRenewalApiEndpoint());
    }
}