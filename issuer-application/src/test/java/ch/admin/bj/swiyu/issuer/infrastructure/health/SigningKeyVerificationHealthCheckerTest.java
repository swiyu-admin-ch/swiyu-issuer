package ch.admin.bj.swiyu.issuer.infrastructure.health;

import ch.admin.bj.swiyu.issuer.common.config.SdjwtProperties;
import ch.admin.bj.swiyu.issuer.domain.openid.credentialrequest.holderbinding.KeyResolver;
import ch.admin.bj.swiyu.issuer.service.JwsSignatureFacade;
import ch.admin.bj.swiyu.jwssignatureservice.factory.strategy.KeyStrategyException;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.Ed25519Signer;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.OctetKeyPairGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.mockito.Mockito;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.Status;

import java.text.ParseException;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

/**
 * Unit tests for shared abstract signing key verification health checker logic.
 */
class SigningKeyVerificationHealthCheckerTest {

    private static final String VERIFICATION_METHOD = "did:example:123#key-1";

    private KeyResolver keyResolver;
    private JwsSignatureFacade jwsSignatureFacade;
    private SdjwtProperties properties;

    @BeforeEach
    void setup() throws JOSEException, KeyStrategyException, ParseException {
        keyResolver = Mockito.mock(KeyResolver.class);
        jwsSignatureFacade = Mockito.mock(JwsSignatureFacade.class);
        properties = new SdjwtProperties();
        properties.setVerificationMethod(VERIFICATION_METHOD);

        // Default signer for tests that do not provide one explicitly
        var ecKey = new ECKeyGenerator(Curve.P_256).keyID("test-key").generate();
        when(jwsSignatureFacade.createSigner(any(), any())).thenReturn(new ECDSASigner(ecKey.toECPrivateKey()));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("successfulVerifications")
    void performCheck_successfulVerification_setsUpStatus(JWK resolvedKey, JWSSigner signer) throws KeyStrategyException {
        when(keyResolver.resolveKey(VERIFICATION_METHOD)).thenReturn(resolvedKey);
        when(jwsSignatureFacade.createSigner(any(), any())).thenReturn(signer);

        var result = performCheck(VERIFICATION_METHOD);

        assertEquals(Status.UP, result.getStatus());
        assertEquals(VERIFICATION_METHOD, result.getDetails().get("signingKeyVerificationMethod"));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("failingVerifications")
    void performCheck_failingVerification_setsDownStatus(String verificationMethod, JWK resolvedKey,
                                                         String detailKey, String expectedDetail) {
        when(keyResolver.resolveKey(verificationMethod)).thenReturn(resolvedKey);

        var result = performCheck(verificationMethod);

        assertEquals(Status.DOWN, result.getStatus());
        assertEquals(expectedDetail, result.getDetails().get(detailKey));
    }

    private Health performCheck(String verificationMethod) {
        properties.setVerificationMethod(verificationMethod);
        var checker = new TestChecker(keyResolver, jwsSignatureFacade, properties);
        Health.Builder builder = Health.up(); // initial state, will be overridden
        checker.performCheck(builder);
        return builder.build();
    }

    private static Stream<Arguments> successfulVerifications() throws JOSEException, ParseException {
        var ecKey = new ECKeyGenerator(Curve.P_256).keyID("test-key").generate();
        var ed25519Key = new OctetKeyPairGenerator(Curve.Ed25519).keyID("test-ed25519-key").generate();

        return Stream.of(
                Arguments.of(JWK.parse(ecKey.toPublicJWK().toJSONString()),
                        new ECDSASigner(ecKey.toECPrivateKey())),
                Arguments.of(JWK.parse(ed25519Key.toPublicJWK().toJSONString()),
                        new Ed25519Signer(ed25519Key))
        );
    }

    private static Stream<Arguments> failingVerifications() throws JOSEException, ParseException {
        var otherEcKey = new ECKeyGenerator(Curve.P_256).keyID("other-key").generate();
        var rsaKey = new RSAKeyGenerator(2048).keyID("test-rsa-key").generate();
        var unknownMethod = "did:example:unknown#k1";

        return Stream.of(
                Arguments.of(unknownMethod, null, "failedDids", unknownMethod),
                Arguments.of(VERIFICATION_METHOD, JWK.parse(otherEcKey.toPublicJWK().toJSONString()),
                        "signingKeyVerificationMethod", "Verification failed for " + VERIFICATION_METHOD),
                Arguments.of(VERIFICATION_METHOD, JWK.parse(rsaKey.toPublicJWK().toJSONString()),
                        "error", "Unsupported signing key type RSA: expected EC or OKP (Ed25519)")
        );
    }

    // Concrete minimal subclass to expose performCheck
    private static class TestChecker extends AbstractSigningKeyVerificationHealthChecker<SdjwtProperties> {
        protected TestChecker(KeyResolver keyResolver, JwsSignatureFacade jwsSignatureFacade, SdjwtProperties properties) {
            super(keyResolver, jwsSignatureFacade, properties);
        }
    }
}
