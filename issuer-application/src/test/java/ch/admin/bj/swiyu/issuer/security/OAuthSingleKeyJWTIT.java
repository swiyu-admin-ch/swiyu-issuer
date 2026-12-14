package ch.admin.bj.swiyu.issuer.security;

import ch.admin.bj.swiyu.issuer.PostgreSQLContainerInitializer;
import com.jayway.jsonpath.JsonPath;
import com.nimbusds.jose.JOSEException;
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
import jakarta.transaction.Transactional;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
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
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static ch.admin.bj.swiyu.issuer.oid4vci.test.CredentialOfferTestData.getMinimalPayloadForCredentialSupportedIdTest;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Tests the management API resource server with a Spring single key.
 * <p>
 * Covers Bearer token authorization (OAuth2 resource server enabled) and verifies that requests using the
 * DPoP scheme are rejected while DPoP support is disabled
 * ({@code application.security.management.dpop-resource-server-enabled=false}).
 */
@SpringBootTest()
@AutoConfigureMockMvc
@Testcontainers
@ActiveProfiles("test")
@ContextConfiguration(initializers = PostgreSQLContainerInitializer.class)
@Transactional
class OAuthSingleKeyJWTIT {
    static final String MANAGEMENT_BASE_URL = "/management/api/credentials";
    static final String STATUS_BASE_URL = "/management/api/status-list";
    static final String MOCK_MVC_BASE_URL = "http://localhost";
    static RSAKey rsaKey;
    /**
     * This key represents a key held by the business issuer used to sign the DPoP requests
     */
    static ECKey holderKey;
    static Path publicKeyPath = Path.of("target/test/public-key.pem");

    @Autowired
    private MockMvc mvc;

    @BeforeAll
    static void setupKey() throws JOSEException, IOException {
        // NOTE: Spring Security supports with fixed pem file only RSA as of 20250707
        rsaKey = new RSAKeyGenerator(2048).generate();
        holderKey = new ECKeyGenerator(Curve.P_256).generate();
        // Write as pem to be loaded by Spring security
        String base64Encoded = Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(rsaKey.toRSAPublicKey().getEncoded());
        String pem = "-----BEGIN PUBLIC KEY-----\n" + base64Encoded + "\n-----END PUBLIC KEY-----";
        Files.createDirectories(publicKeyPath.getParent());
        Files.createFile(publicKeyPath);
        Files.write(publicKeyPath, List.of(pem));
    }

    @AfterAll
    static void tearDownKey() throws IOException {
        Files.deleteIfExists(publicKeyPath);
    }

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("spring.security.oauth2.resourceserver.jwt.public-key-location", () -> "file:" + publicKeyPath.toAbsolutePath());
        registry.add("application.security.management.oauth-resource-server-enabled", () -> "true");
        registry.add("application.security.management.dpop-resource-server-enabled", () -> "false");
    }

    private static String createBearerToken() throws JOSEException {
        var now = new Date();
        var jwtClaims = new JWTClaimsSet.Builder()
                .issueTime(now)
                .expirationTime(new Date(now.getTime() + 60_000))
                .build();
        var jwsHeader = new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(rsaKey.getKeyID()).build();
        var nimbusJwt = new SignedJWT(jwsHeader, jwtClaims);
        nimbusJwt.sign(new RSASSASigner(rsaKey));
        return nimbusJwt.serialize();
    }

    private static String createDPoPBoundAccessToken() throws JOSEException {
        var now = new Date();
        var jwtClaims = new JWTClaimsSet.Builder()
                .issueTime(now)
                .expirationTime(new Date(now.getTime() + 60_000))
                .claim("cnf", Map.of("jkt", holderKey.toPublicJWK().computeThumbprint().toString()))
                .build();
        var jwsHeader = new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(rsaKey.getKeyID()).build();
        var nimbusJwt = new SignedJWT(jwsHeader, jwtClaims);
        nimbusJwt.sign(new RSASSASigner(rsaKey));
        return nimbusJwt.serialize();
    }

    private static String createDPoPProof(String method, String httpUri, String accessToken) throws JOSEException, NoSuchAlgorithmException {
        var jwtClaims = new JWTClaimsSet.Builder()
                .jwtID(UUID.randomUUID().toString())
                .issueTime(new Date())
                .claim("htm", method)
                .claim("htu", httpUri)
                .claim("ath", base64UrlSha256(accessToken))
                .build();
        var jwsHeader = new JWSHeader.Builder(JWSAlgorithm.ES256)
                .jwk(holderKey.toPublicJWK())
                .type(new JOSEObjectType("dpop+jwt"))
                .build();
        var signedJwt = new SignedJWT(jwsHeader, jwtClaims);
        signedJwt.sign(new ECDSASigner(holderKey));
        return signedJwt.serialize();
    }

    private static String base64UrlSha256(String value) throws NoSuchAlgorithmException {
        return Base64.getUrlEncoder().withoutPadding()
                .encodeToString(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    void testPublicAccessWellKnown() throws Exception {
        mvc.perform(get("/oid4vci/.well-known/openid-configuration").accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk());
        mvc.perform(get("/oid4vci/.well-known/oauth-authorization-server").accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk());
        mvc.perform(get("/oid4vci/.well-known/openid-credential-issuer").accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk());
    }

    @Test
    void testManagementEndpoint_whenUnauthorized() throws Exception {

        // Expect the endpoints to block requests if not authorized
        mvc.perform(post(MANAGEMENT_BASE_URL).contentType(MediaType.APPLICATION_JSON).content(getMinimalPayloadForCredentialSupportedIdTest()))
                .andExpect(status().isUnauthorized());

        var randomUUID = UUID.randomUUID();
        mvc.perform(get(MANAGEMENT_BASE_URL + "/" + randomUUID))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void testManagementEndpoint_whenAuthorized() throws Exception {
        var bearerToken = createBearerToken();
        var randomUUID = UUID.randomUUID();
        mvc.perform(get(MANAGEMENT_BASE_URL + "/" + randomUUID)
                        .header("Authorization", "Bearer " + bearerToken))
                .andExpect(status().isNotFound());

        var result = mvc.perform(post(MANAGEMENT_BASE_URL)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(getMinimalPayloadForCredentialSupportedIdTest())
                        .header("Authorization", "Bearer " + bearerToken))
                .andExpect(status().isOk())
                .andReturn();
        String id = JsonPath.read(result.getResponse().getContentAsString(), "$.management_id");
        mvc.perform(get(MANAGEMENT_BASE_URL + "/" + id)
                        .header("Authorization", "Bearer " + bearerToken))
                .andExpect(status().isOk());
    }

    @Test
    void testStatusManagementEndpoint_whenUnauthorized() throws Exception {
        var randomUUID = UUID.randomUUID();
        mvc.perform(post(STATUS_BASE_URL).contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isUnauthorized());
        mvc.perform(get(STATUS_BASE_URL + "/" + randomUUID))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void testStatusManagementEndpoint_whenAuthorized() throws Exception {
        var bearerToken = createBearerToken();
        var randomUUID = UUID.randomUUID();
        mvc.perform(post(STATUS_BASE_URL).contentType(MediaType.APPLICATION_JSON)
                        .header("Authorization", "Bearer " + bearerToken))
                .andExpect(status().isBadRequest());
        mvc.perform(get(STATUS_BASE_URL + "/" + randomUUID)
                        .header("Authorization", "Bearer " + bearerToken))
                .andExpect(status().isNotFound());
    }

    @Test
    void testManagementEndpoint_whenDPoPRejected() throws Exception {
        var accessToken = createDPoPBoundAccessToken();
        var randomUUID = UUID.randomUUID();
        var uri = STATUS_BASE_URL + "/" + randomUUID;
        var proof = createDPoPProof("GET", MOCK_MVC_BASE_URL + uri, accessToken);
        mvc.perform(get(uri)
                        .header("Authorization", "DPoP " + accessToken)
                        .header("DPoP", proof))
                .andExpect(status().isUnauthorized());
    }
}
