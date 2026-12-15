package ch.admin.bj.swiyu.issuer.infrastructure.health;

import ch.admin.bj.swiyu.issuer.common.config.SignatureConfigurationWithHsm;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.ConfigurationOverride;
import ch.admin.bj.swiyu.issuer.domain.openid.credentialrequest.holderbinding.KeyResolver;
import ch.admin.bj.swiyu.issuer.service.JwsSignatureFacade;
import ch.admin.bj.swiyu.jwssignatureservice.factory.strategy.KeyStrategyException;
import ch.admin.bj.swiyu.jwtutil.JwtUtil;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.Ed25519Verifier;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.KeyType;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.springframework.boot.health.contributor.Health;

/**
 * Abstract health checker that validates the signing capability of a configured verification method.
 * Consolidates duplicated logic between concrete implementations.
 *
 * @param <T> concrete SignatureConfiguration type
 */
public abstract class AbstractSigningKeyVerificationHealthChecker<T extends SignatureConfigurationWithHsm> extends CachedHealthChecker {

    private static final String HEALTH_DETAIL_FAILED_DIDS = "failedDids";
    private static final String HEALTH_DETAIL_SIGNING_KEY = "signingKeyVerificationMethod";
    private static final String HEALTH_DETAIL_SIGNING_ERROR = "error";
    private static final String TEST_JWT_SUBJECT = "health-check-test";

    private final KeyResolver keyResolver;
    private final JwsSignatureFacade jwsSignatureFacade;
    private final T properties;

    protected AbstractSigningKeyVerificationHealthChecker(KeyResolver keyResolver,
                                                          JwsSignatureFacade jwsSignatureFacade,
                                                          T properties) {
        this.keyResolver = keyResolver;
        this.jwsSignatureFacade = jwsSignatureFacade;
        this.properties = properties;
    }

    @Override
    protected void performCheck(Health.Builder builder) {
        String verificationMethod = properties.getVerificationMethod();

        JWK jwk = resolveDid(verificationMethod);
        if (jwk == null) {
            builder.down().withDetail(HEALTH_DETAIL_FAILED_DIDS, verificationMethod);
            return;
        }

        try {
            if (verifySigningCapability(jwk)) {
                builder.up().withDetail(HEALTH_DETAIL_SIGNING_KEY, verificationMethod);
            } else {
                builder.down().withDetail(HEALTH_DETAIL_SIGNING_KEY,
                        "Verification failed for " + verificationMethod);
            }
        } catch (Exception e) {
            builder.down()
                    .withDetail(HEALTH_DETAIL_SIGNING_ERROR, e.getMessage())
                    .withDetail(HEALTH_DETAIL_SIGNING_KEY, verificationMethod);
        }
    }

    private boolean verifySigningCapability(JWK jwk) throws KeyStrategyException, JOSEException {
        ConfigurationOverride override = new ConfigurationOverride(null, null, null, null);
        var signer = jwsSignatureFacade.createSigner(properties, override);

        JWSHeader header = JwtUtil.prepareHeaderBuilder(signer).build();
        JWTClaimsSet payload = new JWTClaimsSet.Builder()
                .subject(TEST_JWT_SUBJECT)
                .build();
        SignedJWT testJwt = new SignedJWT(header, payload);
        testJwt.sign(signer);
        return verifySignature(testJwt, jwk);
    }

    private boolean verifySignature(SignedJWT signedJwt, JWK jwk) throws JOSEException {
        JWSVerifier verifier = createVerifier(jwk);
        return signedJwt.verify(verifier);
    }

    private JWK resolveDid(String verificationMethod) {
        if (verificationMethod == null || verificationMethod.isBlank()) {
            return null;
        }
        try {
            return keyResolver.resolveKey(verificationMethod);
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Creates a {@link JWSVerifier} matching the key type of the given JWK.
     *
     * @param jwk The JWK containing the public key
     * @return A verifier able to verify signatures made with the corresponding key
     * @throws JOSEException if the key type is unsupported or the key is malformed
     *         (for example an OKP key that does not use the Ed25519 curve)
     */
    private static JWSVerifier createVerifier(JWK jwk) throws JOSEException {
        KeyType keyType = jwk.getKeyType();

        if (KeyType.OKP.equals(keyType)) {
            return new Ed25519Verifier(jwk.toOctetKeyPair());
        }
        if (KeyType.EC.equals(keyType)) {
            return new ECDSAVerifier(jwk.toECKey());
        }
        throw new JOSEException("Unsupported signing key type " + keyType + ": expected EC or OKP (Ed25519)");
    }
}

