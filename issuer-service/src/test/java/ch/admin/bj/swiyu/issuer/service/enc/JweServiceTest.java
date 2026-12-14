package ch.admin.bj.swiyu.issuer.service.enc;

import ch.admin.bj.swiyu.issuer.common.config.ApplicationProperties;
import ch.admin.bj.swiyu.issuer.common.exception.Oid4vcException;
import ch.admin.bj.swiyu.issuer.domain.openid.EncryptionKey;
import ch.admin.bj.swiyu.issuer.domain.openid.EncryptionKeyRepository;
import ch.admin.bj.swiyu.issuer.domain.openid.metadata.IssuerCredentialRequestEncryption;
import ch.admin.bj.swiyu.issuer.domain.openid.metadata.IssuerMetadata;
import ch.admin.bj.swiyu.jweutil.JweUtil;
import com.nimbusds.jose.Algorithm;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.time.Duration;
import java.util.LinkedList;
import java.util.List;
import java.util.UUID;

import static ch.admin.bj.swiyu.issuer.common.exception.CredentialRequestError.INVALID_ENCRYPTION_PARAMETERS;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Verifies JWE-facing behavior of {@link JweService}:
 */
class JweServiceTest {
    static final Duration KEY_ROTATION_INTERVAL = Duration.ofSeconds(10);
    private JweService jweService;
    private EncryptionKeyRepository encryptionKeyRepository;
    private List<EncryptionKey> encryptionKeyTestCache;
    private IssuerMetadata issuerMetadata;
    private ApplicationProperties applicationProperties;
    private EncryptionKeyService encryptionKeyService;

    @BeforeEach
    void setUp() {
        setupMockRepository();
        applicationProperties = Mockito.mock(ApplicationProperties.class);
        Mockito.when(applicationProperties.isEncryptionEnforce()).thenReturn(true);
        issuerMetadata = IssuerMetadata.builder()
                .requestEncryption(IssuerCredentialRequestEncryption.builder()
                        .encRequired(true)
                        .build())
                .build();
        encryptionKeyService = new EncryptionKeyService(applicationProperties, encryptionKeyRepository);
        jweService = new JweService(applicationProperties, issuerMetadata, encryptionKeyService);
        Mockito.when(applicationProperties.getEncryptionKeyRotationInterval())
                .thenReturn(KEY_ROTATION_INTERVAL);
        Mockito.when(applicationProperties.getMaxCompressedCipherTextLength())
                .thenReturn(20_971_520);
        Mockito.when(applicationProperties.getMaxDecompressedPayloadLength())
                .thenReturn(20_971_520);
        encryptionKeyService.rotateEncryptionKeys();
    }

    /**
     * Ensures issuer metadata exposes supported enc/zip values populated by the service
     */
    @Test
    void testIssuerMetadataWithEncryptionOptions() {
        jweService.issuerMetadataWithEncryptionOptions();
        assertThat(issuerMetadata.getRequestEncryption()).isNotNull();
        assertThat(issuerMetadata.getResponseEncryption()).isNotNull();
        var requestEncryption = issuerMetadata.getRequestEncryption();
        var responseEncryption = issuerMetadata.getResponseEncryption();
        for (var encryptionSpec : List.of(requestEncryption, responseEncryption)) {
            assertThat(encryptionSpec.getEncValuesSupported()).doesNotContain("A128GCM").contains("A256GCM");
            assertThat(encryptionSpec.getZipValuesSupported()).contains("DEF");
        }
    }

    /**
     * Verifies decrypt succeeds when using an active key from the published JWKS
     */
    @Test
    void decryptsWithActiveKey() {
        jweService.issuerMetadataWithEncryptionOptions();
        var jwks = assertDoesNotThrow(() -> JWKSet.parse(issuerMetadata.getRequestEncryption().getJwks()));
        var activeKey = jwks.getKeys().getFirst();

        String plaintext = "Hello World";
        String encrypted = createEncryptedMessage(plaintext, activeKey);
        String decrypted = assertDoesNotThrow(() -> jweService.decrypt(encrypted));
        assertEquals(plaintext, decrypted);
    }

    /**
     * Confirms decryption fails for a JWE encrypted with an unknown/foreign key ID
     */
    @Test
    void rejectsUnknownKeyId() throws JOSEException {
        jweService.issuerMetadataWithEncryptionOptions();
        ECKey foreignKey = new ECKeyGenerator(Curve.P_256)
                .algorithm(new Algorithm("ECDH-ES"))
                .keyID(UUID.randomUUID().toString())
                .generate();
        String encrypted = createEncryptedMessage("Hello", foreignKey);
        assertThrows(Oid4vcException.class, () -> jweService.decrypt(encrypted));
    }

    /**
     * A freshly started instance must accept an encrypted request before anything has asked it for its
     * metadata, e.g. from a wallet that fetched the metadata from another instance.
     */
    @Test
    void decrypt_beforeIssuerMetadataIsBuilt_decryptsAndInitializesEncryptionOptions() {
        issuerMetadata.setRequestEncryption(null);
        var jwks = assertDoesNotThrow(() -> JWKSet.parse(encryptionKeyService.getActivePublicKeys()));
        var activeKey = jwks.getKeys().getFirst();
        String encrypted = createEncryptedMessage("Hello World", activeKey);

        String decrypted = assertDoesNotThrow(() -> jweService.decrypt(encrypted));

        assertEquals("Hello World", decrypted);
        assertThat(issuerMetadata.getRequestEncryption()).isNotNull();
    }

    @Test
    void rejectMissingEncryption() {
        assertThrows(Oid4vcException.class, () -> jweService.decryptRequest("Anything", "application/json"));
    }

    @Test
    void rejectsPlaintextBeforeIssuerMetadataIsRenderedWhenEncryptionIsEnforced() {
        issuerMetadata.setRequestEncryption(null);

        var exception = assertThrows(Oid4vcException.class,
                () -> jweService.decryptRequest("{}", "application/json"));

        assertThat(exception.getError()).isEqualTo(INVALID_ENCRYPTION_PARAMETERS);
    }

    /**
     * Verifies that JWE decryption is rejected once the decrypted/decompressed payload exceeds the
     * configured {@code maxDecompressedPayloadLength}. This is a defense-in-depth mitigation against
     * JWE decompression bomb attacks (EIDOMNI-1117 / EIDSEC-843), where a small, highly-compressible
     * ciphertext expands into a disproportionately large plaintext payload.
     */
    @Test
    void decrypt_whenDecompressedPayloadExceedsLimit_thenThrowsOid4vcException() {
        jweService.issuerMetadataWithEncryptionOptions();
        var jwks = assertDoesNotThrow(() -> JWKSet.parse(issuerMetadata.getRequestEncryption().getJwks()));
        var activeKey = jwks.getKeys().getFirst();

        // Highly repetitive payload compresses well, allowing a small ciphertext to expand
        // into a decompressed payload larger than the configured limit.
        String plaintext = "a".repeat(50_000);
        Mockito.when(applicationProperties.getMaxDecompressedPayloadLength())
                .thenReturn(plaintext.length() - 1);
        String encrypted = createEncryptedMessage(plaintext, activeKey);

        Oid4vcException exception = assertThrows(Oid4vcException.class, () -> jweService.decrypt(encrypted));
        assertThat(exception.getMessage()).contains("JWE Object could not be decrypted");
    }

    private void setupMockRepository() {
        encryptionKeyTestCache = new LinkedList<>();
        encryptionKeyRepository = Mockito.mock(EncryptionKeyRepository.class);
        Mockito.when(encryptionKeyRepository.save(Mockito.any(EncryptionKey.class)))
                .then(invocationOnMock -> {
                    EncryptionKey savedObject = invocationOnMock.getArgument(0);
                    encryptionKeyTestCache.add(savedObject);
                    return savedObject;
                });
        Mockito.when(encryptionKeyRepository.findAll())
                .thenReturn(encryptionKeyTestCache);
    }

    private String createEncryptedMessage(String message, JWK key) {
        return JweUtil.encrypt(message, key);
    }
}
