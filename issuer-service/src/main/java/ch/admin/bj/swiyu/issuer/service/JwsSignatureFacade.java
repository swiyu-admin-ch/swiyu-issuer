package ch.admin.bj.swiyu.issuer.service;

import ch.admin.bj.swiyu.issuer.common.config.ApplicationProperties;
import ch.admin.bj.swiyu.issuer.common.config.HSMProperties;
import ch.admin.bj.swiyu.issuer.common.config.KeyOnlySignatureConfiguration;
import ch.admin.bj.swiyu.issuer.common.config.SignatureConfiguration;
import ch.admin.bj.swiyu.issuer.common.config.SignatureConfigurationWithHsm;
import ch.admin.bj.swiyu.issuer.common.exception.ConfigurationException;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.ConfigurationOverride;
import ch.admin.bj.swiyu.jwssignatureservice.JwsSignatureService;
import ch.admin.bj.swiyu.jwssignatureservice.dto.HSMPropertiesDto;
import ch.admin.bj.swiyu.jwssignatureservice.dto.SignatureConfigurationDto;
import ch.admin.bj.swiyu.jwssignatureservice.factory.strategy.KeyStrategyException;
import com.nimbusds.jose.JWSSigner;
import lombok.AllArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import org.springframework.cache.annotation.Cacheable;
import org.springframework.stereotype.Service;

import java.util.Optional;

import static ch.admin.bj.swiyu.issuer.common.config.CacheConfig.JWS_SIGNER_CACHE;

/**
 * Facade service for creating {@link JWSSigner} instances using the {@link JwsSignatureService}.
 * <p>
 * This class provides a simplified interface to create signers for given signature configurations,
 * supporting both software and HSM-based key management. Signers are cached to optimize performance.
 * <p>
 * Instances of this class should be created via dependency injection (e.g., by Spring),
 * as it requires a {@link JwsSignatureService} dependency.
 */
@Slf4j
@Service
@AllArgsConstructor
public class JwsSignatureFacade {

    private final JwsSignatureService jwsSignatureService;
    private final ApplicationProperties applicationProperties;


    /**
     * Creates a JWS signer with optional configuration overrides.
     *
     * @param signatureConfigurationWithHsm the base signature configuration
     * @param override                      the configuration override (keyId, keyPin, verificationMethod).
     *                                      A null or blank keyId / keyPin falls back to the default from the HSM configuration.
     * @return a configured JWS signer instance
     * @throws KeyStrategyException   if signer creation fails
     * @throws ConfigurationException if the configuration is invalid or verification method not found
     */
    @Cacheable(JWS_SIGNER_CACHE)
    public JWSSigner createSigner(SignatureConfigurationWithHsm signatureConfigurationWithHsm, ConfigurationOverride override)
            throws KeyStrategyException {

        validateNotNull(signatureConfigurationWithHsm, override);

        SignatureConfiguration resolvedConfig = resolveConfiguration(signatureConfigurationWithHsm, override);
        SignatureConfigurationDto dto = mapToDto(resolvedConfig);

        // null tells the JwsSignatureService to keep the default key id / key pin from the HSM configuration
        String keyId = override.hasKeyId() ? override.keyId() : null;
        String keyPin = override.hasKeyPin() ? override.keyPin() : null;

        return jwsSignatureService.createSigner(dto, keyId, keyPin);
    }

    /**
     * Resolves the signature configuration to use for the given override.
     * <p>
     * Resolution order:
     * <ol>
     *     <li>No verification method in the override: the base (default) configuration.</li>
     *     <li>Verification method equals the default one: the base configuration.</li>
     *     <li>HSM configured and an explicit key id in the override: the base configuration
     *     (the key id is applied on the HSM configuration).</li>
     *     <li>A signing key from the application config matches the verification method: that signing key.</li>
     *     <li>Only if {@code ALLOW_DEFAULT_HSM_KEY_FALLBACK} is enabled and an HSM is configured but the override
     *     has no key id: the base configuration with the default HSM key. The verification method of the override
     *     must then reference the public key of the default HSM key in the DID document.</li>
     *     <li>Otherwise a {@link ConfigurationException} is thrown.</li>
     * </ol>
     *
     * @param baseConfig Base configuration in which the search will take place
     * @param override   which may contain an alternative verification method and HSM key
     * @return the configuration to create the signer with
     * @throws ConfigurationException if no suitable configuration was found
     */
    private SignatureConfiguration resolveConfiguration(SignatureConfigurationWithHsm baseConfig, ConfigurationOverride override) {
        String verificationMethod = override.verificationMethod();

        if (StringUtils.isEmpty(verificationMethod)) {
            return baseConfig;
        }

        // handles default key
        if (baseConfig.getVerificationMethod().equals(verificationMethod)) {
            return baseConfig;
        }

        // handles hsm using JCA (Java Cryptography Architecture) or PKCS#11 use
        if (baseConfig.supportsHSM() && override.hasKeyId()) {
            return baseConfig;
        }

        // handles signing keys from application config file
        Optional<KeyOnlySignatureConfiguration> signingKey = findMatchingSigningKey(baseConfig, override.issuerDid(), verificationMethod);
        if (signingKey.isPresent()) {
            return signingKey.get();
        }

        // opt-in fallback to the default HSM key if no key id was provided in the override
        if (baseConfig.supportsHSM() && applicationProperties.isAllowDefaultHsmKeyFallback()) {
            log.warn("No key_id in configuration override for verification method {}; falling back to default HSM key",
                    verificationMethod);
            return baseConfig;
        }

        throw new ConfigurationException("No signing key found for verification method: " + verificationMethod);
    }

    /**
     * Searches the signing keys from the application config for one with the given verification method.
     * The issuer DID is not required for the lookup; it is only used to warn about a mismatching DID.
     */
    private Optional<KeyOnlySignatureConfiguration> findMatchingSigningKey(SignatureConfigurationWithHsm baseConfig, String issuerDid, String verificationMethod) {
        if (verificationMethod == null || !baseConfig.supportsSigningKeys()) {
            return Optional.empty();
        }

        // warn if verification method does not start with the same did
        if (issuerDid != null && !verificationMethod.startsWith(issuerDid)) {
            log.warn("Verification method {} does not start with issuer DID: {}", verificationMethod, issuerDid);
        }

        return baseConfig.getSigningKeys().stream()
                .filter(key -> key.getVerificationMethod().equals(verificationMethod))
                .findFirst();
    }


    /**
     * Ensures input are not null
     *
     * @param signatureConfigurationWithHsm config to be validated
     * @param override                      override to be validated
     * @throws ConfigurationException if one of the inputs was null
     */
    private void validateNotNull(SignatureConfigurationWithHsm signatureConfigurationWithHsm, ConfigurationOverride override) {
        if (signatureConfigurationWithHsm == null) {
            throw new ConfigurationException("Signature configuration cannot be null.");
        }

        if (override == null) {
            throw new ConfigurationException("Configuration override cannot be null.");
        }
    }

    private HSMPropertiesDto mapHsmProperties(HSMProperties hsm) {
        if (hsm == null) {
            return null;
        }

        return HSMPropertiesDto.builder()
                .userPin(hsm.getUserPin())
                .keyId(hsm.getKeyId())
                .keyPin(hsm.getKeyPin())
                .pkcs11Config(hsm.getPkcs11Config())
                .user(hsm.getUser())
                .host(hsm.getHost())
                .port(hsm.getPort())
                .password(hsm.getPassword())
                .proxyUser(hsm.getProxyUser())
                .proxyPassword(hsm.getProxyPassword())
                .build();
    }

    private SignatureConfigurationDto mapToDto(SignatureConfiguration config) {
        return SignatureConfigurationDto.builder()
                .keyManagementMethod(config.getKeyManagementMethod())
                .privateKey(config.getPrivateKey())
                .hsm(mapHsmProperties(config.getHsm()))
                .pkcs11Config(config.getPkcs11Config())
                .verificationMethod(config.getVerificationMethod())
                .build();
    }
}