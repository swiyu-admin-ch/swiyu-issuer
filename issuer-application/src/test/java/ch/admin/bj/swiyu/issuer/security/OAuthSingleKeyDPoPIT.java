package ch.admin.bj.swiyu.issuer.security;

import ch.admin.bj.swiyu.issuer.PostgreSQLContainerInitializer;
import ch.admin.bj.swiyu.issuer.domain.oauth.DPoPCacheEntry;
import ch.admin.bj.swiyu.issuer.domain.oauth.DPoPCacheEntryRepository;
import ch.admin.bj.swiyu.issuer.service.dpop.DemonstratingProofOfPossessionCacheService;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Tests the management API resource server with DPoP-bound access tokens (RFC 9449).
 * DPoP support is enabled via the application.dpop-resource-server-enabled flag.
 */
@SpringBootTest()
@AutoConfigureMockMvc
@Testcontainers
@ActiveProfiles("test")
@ContextConfiguration(initializers = PostgreSQLContainerInitializer.class)
class OAuthSingleKeyDPoPIT {
    static final String STATUS_BASE_URL = "/management/api/status-list";
    static final String MOCK_MVC_BASE_URL = "http://localhost";
    /**
     * Using Spring Single Key. In production one should use the full OAuth configuration.
     * Spring Security only supports RSA for single hardcoded key.
     * This is though enough for this test of the security chain
     */
    static RSAKey oauthKey;
    /**
     * This key represents a key held by the business issuer used to sign the DPoP requests
     */
    static ECKey businessIssuerKey;
    static Path oauthPublicKeyPath = Path.of("target/test/public-key-dpop.pem");

    @Autowired
    private MockMvc mvc;

    @Autowired
    private DPoPCacheEntryRepository dPoPCacheEntryRepository;

    @Autowired
    private DemonstratingProofOfPossessionCacheService dPoPCacheService;

    @BeforeAll
    static void setupKey() throws Exception {
        oauthKey = new RSAKeyGenerator(2048).generate();
        businessIssuerKey = new ECKeyGenerator(Curve.P_256).generate();
        // Write as pem to be loaded by Spring security
        String base64EncodedOAuthPublicKey = Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(oauthKey.toRSAPublicKey().getEncoded());
        String pemOAuthPublicKey = "-----BEGIN PUBLIC KEY-----\n" + base64EncodedOAuthPublicKey + "\n-----END PUBLIC KEY-----";
        Files.createDirectories(oauthPublicKeyPath.getParent());
        Files.createFile(oauthPublicKeyPath);
        Files.write(oauthPublicKeyPath, List.of(pemOAuthPublicKey));
    }

    @AfterAll
    static void tearDownKey() throws IOException {
        Files.deleteIfExists(oauthPublicKeyPath);
    }

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("spring.security.oauth2.resourceserver.jwt.public-key-location", () -> "file:" + oauthPublicKeyPath.toAbsolutePath());
        registry.add("application.security.management.dpop-resource-server-enabled", () -> "true");
        registry.add("application.security.management.oauth-resource-server-enabled", () -> "true");
    }

    private static String createDPoPBoundAccessToken() throws Exception {
        var jti = UUID.randomUUID().toString();
        var now = new Date();
        var jwtClaims = new JWTClaimsSet.Builder()
                .issueTime(now)
                .expirationTime(new Date(now.getTime() + 60_000))
                .jwtID(jti)
                .claim("cnf", Map.of("jkt", businessIssuerKey.toPublicJWK().computeThumbprint().toString()))
                .build();
        var jwsHeader = new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(oauthKey.getKeyID()).build();
        var nimbusJwt = new SignedJWT(jwsHeader, jwtClaims);
        nimbusJwt.sign(new RSASSASigner(oauthKey));
        return nimbusJwt.serialize();
    }

    private static String createBearerToken() throws Exception {
        var now = new Date();
        var jwtClaims = new JWTClaimsSet.Builder()
                .issueTime(now)
                .expirationTime(new Date(now.getTime() + 60_000))
                .build();
        var jwsHeader = new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(oauthKey.getKeyID()).build();
        var nimbusJwt = new SignedJWT(jwsHeader, jwtClaims);
        nimbusJwt.sign(new RSASSASigner(oauthKey));
        return nimbusJwt.serialize();
    }

    private static String createDPoPProof(String method, String httpUri, String accessToken) throws Exception {
        return createDPoPProof(method, httpUri, accessToken, UUID.randomUUID().toString());
    }

    private static String createDPoPProof(String method, String httpUri, String accessToken, String jti) throws Exception {
        var jwtClaims = new JWTClaimsSet.Builder()
                .jwtID(jti)
                .issueTime(new Date())
                .claim("htm", method)
                .claim("htu", httpUri)
                .claim("ath", base64UrlSha256(accessToken))
                .build();
        var jwsHeader = new JWSHeader.Builder(JWSAlgorithm.ES256)
                .jwk(businessIssuerKey.toPublicJWK())
                .type(new JOSEObjectType("dpop+jwt"))
                .build();
        var signedJwt = new SignedJWT(jwsHeader, jwtClaims);
        signedJwt.sign(new ECDSASigner(businessIssuerKey));
        return signedJwt.serialize();
    }

    private static String base64UrlSha256(String value) throws NoSuchAlgorithmException {
        return Base64.getUrlEncoder().withoutPadding()
                .encodeToString(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    void testManagementEndpoint_whenDPoPAuthorized() throws Exception {
        var accessToken = createDPoPBoundAccessToken();
        var randomUUID = UUID.randomUUID();
        var uri = STATUS_BASE_URL + "/" + randomUUID;
        var proof = createDPoPProof("GET", MOCK_MVC_BASE_URL + uri, accessToken);
        mvc.perform(get(uri)
                        .header("Authorization", "DPoP " + accessToken)
                        .header("DPoP", proof))
                .andExpect(status().isNotFound());
    }

    @Test
    void testManagementEndpoint_whenDPoPProofIsReplayed() throws Exception {
        var accessToken = createDPoPBoundAccessToken();
        var randomUUID = UUID.randomUUID();
        var uri = STATUS_BASE_URL + "/" + randomUUID;
        var jti = UUID.randomUUID().toString();
        var proof = createDPoPProof("GET", MOCK_MVC_BASE_URL + uri, accessToken, jti);

        mvc.perform(get(uri)
                        .header("Authorization", "DPoP " + accessToken)
                        .header("DPoP", proof))
                .andExpect(status().isNotFound());

        var cachedEntry = dPoPCacheEntryRepository.findById(base64UrlSha256(jti));
        assertThat(cachedEntry).isPresent();
        assertThat(cachedEntry.get().getJwkThumbprint())
                .isEqualTo(businessIssuerKey.toPublicJWK().computeThumbprint().toString());
        assertThat(cachedEntry.get().getIssuedAt()).isNotNull();
        assertThat(cachedEntry.get().getExpiresAt()).isAfter(cachedEntry.get().getIssuedAt());

        mvc.perform(get(uri)
                        .header("Authorization", "DPoP " + accessToken)
                        .header("DPoP", proof))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void testDPoPCacheCleanupDeletesOnlyExpiredEntries() {
        var expiredKey = "expired-" + UUID.randomUUID();
        var activeKey = "active-" + UUID.randomUUID();
        var now = Instant.now();
        dPoPCacheEntryRepository.save(DPoPCacheEntry.builder()
                .key(expiredKey)
                .jwkThumbprint("expired-thumbprint")
                .issuedAt(now.minusSeconds(120))
                .expiresAt(now.minusSeconds(1))
                .build());
        dPoPCacheEntryRepository.save(DPoPCacheEntry.builder()
                .key(activeKey)
                .jwkThumbprint("active-thumbprint")
                .issuedAt(now)
                .expiresAt(now.plusSeconds(3600))
                .build());

        try {
            dPoPCacheService.cleanExpiredEntries();

            assertThat(dPoPCacheEntryRepository.findById(expiredKey)).isEmpty();
            assertThat(dPoPCacheEntryRepository.findById(activeKey)).isPresent();
        } finally {
            dPoPCacheEntryRepository.deleteByCacheKey(expiredKey);
            dPoPCacheEntryRepository.deleteByCacheKey(activeKey);
        }
    }

    @Test
    void testManagementEndpoint_whenDPoPProofMissing() throws Exception {
        var accessToken = createDPoPBoundAccessToken();
        var randomUUID = UUID.randomUUID();
        mvc.perform(get(STATUS_BASE_URL + "/" + randomUUID)
                        .header("Authorization", "DPoP " + accessToken))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void testManagementEndpoint_whenDPoPProofHasWrongAth() throws Exception {
        var accessToken = createDPoPBoundAccessToken();
        var otherToken = createDPoPBoundAccessToken();
        var randomUUID = UUID.randomUUID();
        var uri = STATUS_BASE_URL + "/" + randomUUID;
        // ath is computed over a different access token than the one presented
        var proof = createDPoPProof("GET", MOCK_MVC_BASE_URL + uri, otherToken);
        mvc.perform(get(uri)
                        .header("Authorization", "DPoP " + accessToken)
                        .header("DPoP", proof))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void testManagementEndpoint_whenDPoPProofHasWrongHtu() throws Exception {
        var accessToken = createDPoPBoundAccessToken();
        var randomUUID = UUID.randomUUID();
        var uri = STATUS_BASE_URL + "/" + randomUUID;
        var proof = createDPoPProof("GET", MOCK_MVC_BASE_URL + "/management/api/credentials/" + randomUUID, accessToken);
        mvc.perform(get(uri)
                        .header("Authorization", "DPoP " + accessToken)
                        .header("DPoP", proof))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void testManagementEndpoint_whenAccessTokenNotDPoPBound() throws Exception {
        var accessToken = createBearerToken(); // no cnf.jkt claim
        var randomUUID = UUID.randomUUID();
        var uri = STATUS_BASE_URL + "/" + randomUUID;
        var proof = createDPoPProof("GET", MOCK_MVC_BASE_URL + uri, accessToken);
        mvc.perform(get(uri)
                        .header("Authorization", "DPoP " + accessToken)
                        .header("DPoP", proof))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void testManagementEndpoint_whenBearerStillAuthorized() throws Exception {
        var bearerToken = createBearerToken();
        var randomUUID = UUID.randomUUID();
        mvc.perform(get(STATUS_BASE_URL + "/" + randomUUID)
                        .header("Authorization", "Bearer " + bearerToken))
                .andExpect(status().isNotFound());
    }
}
