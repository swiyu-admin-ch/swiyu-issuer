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
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.Status;

import java.text.ParseException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

/**
 * Unit tests for shared abstract signing key verification health checker logic.
 */
class SigningKeyVerificationHealthCheckerTest {

    private KeyResolver keyResolver;
    private JwsSignatureFacade jwsSignatureFacade;
    private SdjwtProperties properties;

    @BeforeEach
    void setup() throws JOSEException, KeyStrategyException, ParseException {
        keyResolver = Mockito.mock(KeyResolver.class);
        jwsSignatureFacade = Mockito.mock(JwsSignatureFacade.class);
        properties = new SdjwtProperties();
        properties.setVerificationMethod("did:example:123#key-1");

        // Provide a mock JWK for DID resolution (public EC key)
        var ecKey = new ECKeyGenerator(Curve.P_256).keyID("test-key").generate();
        when(keyResolver.resolveKey("did:example:123#key-1")).thenReturn(JWK.parse(ecKey.toPublicJWK().toJSONString()));

        // Provide a signer that can sign ES256
        JWSSigner signer = new ECDSASigner(ecKey.toECPrivateKey());
        when(jwsSignatureFacade.createSigner(any(), any())).thenReturn(signer);
    }

    @Test
    void performCheck_successfulVerification_setsUpStatus() {
        var checker = new TestChecker(keyResolver, jwsSignatureFacade, properties);
        Health.Builder builder = Health.up(); // initial state, will be overridden
        checker.performCheck(builder);
        var result = builder.build();
        assertEquals(Status.UP, result.getStatus());
        assertTrue(result.getDetails().containsKey("signingKeyVerificationMethod"));
        assertEquals("did:example:123#key-1", result.getDetails().get("signingKeyVerificationMethod"));
    }

    @Test
    void performCheck_failedDidResolution_setsDownStatus() {
        properties.setVerificationMethod("did:example:unknown#k1");
        when(keyResolver.resolveKey("did:example:unknown#k1")).thenReturn(null); // simulate failure
        var checker = new TestChecker(keyResolver, jwsSignatureFacade, properties);
        Health.Builder builder = Health.up();
        checker.performCheck(builder);
        var result = builder.build();
        assertEquals(Status.DOWN, result.getStatus());
        assertTrue(result.getDetails().containsKey("failedDids"));
        assertEquals("did:example:unknown#k1", result.getDetails().get("failedDids"));
    }

    @Test
    void performCheck_successfulEd25519Verification_setsUpStatus() throws JOSEException, KeyStrategyException, ParseException {
        var ed25519Key = new OctetKeyPairGenerator(Curve.Ed25519).keyID("test-ed25519-key").generate();
        when(keyResolver.resolveKey("did:example:123#key-1"))
                .thenReturn(JWK.parse(ed25519Key.toPublicJWK().toJSONString()));
        when(jwsSignatureFacade.createSigner(any(), any())).thenReturn(new Ed25519Signer(ed25519Key));

        var checker = new TestChecker(keyResolver, jwsSignatureFacade, properties);
        Health.Builder builder = Health.up();
        checker.performCheck(builder);
        var result = builder.build();

        assertEquals(Status.UP, result.getStatus());
        assertEquals("did:example:123#key-1", result.getDetails().get("signingKeyVerificationMethod"));
    }

    @Test
    void performCheck_verificationFailure_setsDownStatus() throws JOSEException, KeyStrategyException, ParseException {
        // The JWK returned by DID resolution does not match the key used for signing
        var otherEcKey = new ECKeyGenerator(Curve.P_256).keyID("other-key").generate();
        when(keyResolver.resolveKey("did:example:123#key-1"))
                .thenReturn(JWK.parse(otherEcKey.toPublicJWK().toJSONString()));

        var checker = new TestChecker(keyResolver, jwsSignatureFacade, properties);
        Health.Builder builder = Health.up();
        checker.performCheck(builder);
        var result = builder.build();

        assertEquals(Status.DOWN, result.getStatus());
        assertEquals("Verification failed for did:example:123#key-1",
                result.getDetails().get("signingKeyVerificationMethod"));
    }

    @Test
    void performCheck_unsupportedKeyType_setsDownStatus() throws JOSEException, ParseException {
        var rsaKey = new RSAKeyGenerator(2048).keyID("test-rsa-key").generate();
        when(keyResolver.resolveKey("did:example:123#key-1"))
                .thenReturn(JWK.parse(rsaKey.toPublicJWK().toJSONString()));

        var checker = new TestChecker(keyResolver, jwsSignatureFacade, properties);
        Health.Builder builder = Health.up();
        checker.performCheck(builder);
        var result = builder.build();

        assertEquals(Status.DOWN, result.getStatus());
        var error = result.getDetails().get("error");
        assertNotNull(error);
        assertTrue(error.toString().contains("Unsupported signing key type"));
        assertEquals("did:example:123#key-1", result.getDetails().get("signingKeyVerificationMethod"));
    }

    // Concrete minimal subclass to expose performCheck
    private static class TestChecker extends AbstractSigningKeyVerificationHealthChecker<SdjwtProperties> {
        protected TestChecker(KeyResolver keyResolver, JwsSignatureFacade jwsSignatureFacade, SdjwtProperties properties) {
            super(keyResolver, jwsSignatureFacade, properties);
        }
    }
}

