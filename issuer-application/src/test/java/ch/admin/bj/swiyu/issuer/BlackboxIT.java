package ch.admin.bj.swiyu.issuer;


import ch.admin.bj.swiyu.issuer.common.config.SdjwtProperties;
import ch.admin.bj.swiyu.issuer.common.config.SwiyuProperties;
import ch.admin.bj.swiyu.issuer.domain.openid.metadata.IssuerMetadata;
import ch.admin.bj.swiyu.issuer.dto.CredentialManagementDto;
import ch.admin.bj.swiyu.issuer.dto.credentialoffer.CreateCredentialOfferRequestDto;
import ch.admin.bj.swiyu.issuer.dto.credentialoffer.CredentialWithDeeplinkResponseDto;
import ch.admin.bj.swiyu.issuer.dto.credentialoffer.TransactionCodeConfigDto;
import ch.admin.bj.swiyu.issuer.dto.oid4vci.CredentialResponseEncryptionDto;
import ch.admin.bj.swiyu.issuer.dto.oid4vci.NonceResponseDto;
import ch.admin.bj.swiyu.issuer.dto.oid4vci.OAuthAuthorizationServerMetadataDto;
import ch.admin.bj.swiyu.issuer.dto.oid4vci.OAuthTokenDto;
import ch.admin.bj.swiyu.issuer.dto.oid4vci.issuance.CreateCredentialRequestDto;
import ch.admin.bj.swiyu.issuer.dto.oid4vci.issuance.CredentialObjectDto;
import ch.admin.bj.swiyu.issuer.dto.oid4vci.issuance.CredentialResponseDto;
import ch.admin.bj.swiyu.issuer.dto.oid4vci.issuance.ProofsDto;
import ch.admin.bj.swiyu.issuer.dto.statuslist.StatusListDto;
import ch.admin.bj.swiyu.issuer.management.infrastructure.web.controller.StatusListTestHelper;
import ch.admin.bj.swiyu.issuer.service.statusregistry.StatusRegistryTokenService;
import ch.admin.bj.swiyu.issuer.util.DemonstratingProofOfPossessionTestUtil;
import com.github.dockerjava.zerodep.shaded.org.apache.hc.core5.net.URIBuilder;
import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.ECDHDecrypter;
import com.nimbusds.jose.crypto.ECDHEncrypter;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.*;
import com.nimbusds.jwt.EncryptedJWT;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.jetbrains.annotations.NotNull;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockserver.client.MockServerClient;
import org.mockserver.model.HttpRequest;
import org.mockserver.model.HttpResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.mockserver.MockServerContainer;
import org.testcontainers.utility.DockerImageName;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;

import java.net.URI;
import java.util.*;
import java.util.stream.IntStream;

import static ch.admin.bj.swiyu.issuer.service.test.TestKeysUtils.encryptionKey;
import static ch.admin.bj.swiyu.issuer.service.test.TestKeysUtils.signingKey;
import static ch.admin.bj.swiyu.issuer.oid4vci.test.CredentialOfferTestData.getUniversityCredentialSubjectData;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.mockito.Mockito.doReturn;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Tests taking the whole application as blackbox, emulating partially a business issuer and a wallet
 */
@SpringBootTest()
@DisplayName("Blackbox Test")
@AutoConfigureMockMvc
@Testcontainers
@ActiveProfiles({"test", "signed-metadata"})
@ContextConfiguration(initializers = PostgreSQLContainerInitializer.class)
class BlackboxIT {
    private static final String CREDENTIAL_MANAGEMENT_BASE_URL = "/management/api/credentials";
    @Container
    static MockServerContainer mockServerContainer = new MockServerContainer(
            DockerImageName.parse("mockserver/mockserver:9.4.0")
    );
    static MockServerClient mockServerClient;
    protected StatusListTestHelper statusListTestHelper;
    @Autowired
    protected SwiyuProperties swiyuProperties;
    @Autowired
    private SdjwtProperties sdjwtProperties;
    @Autowired
    private ObjectMapper objectMapper;
    @Autowired
    private MockMvc mvc;
    @Autowired
    private ObjectMapper mapper;
    @MockitoSpyBean
    private StatusRegistryTokenService statusRegistryTokenService;

    @DynamicPropertySource
    static void overrideProperties(DynamicPropertyRegistry registry) {
        mockServerClient =
                new MockServerClient(
                        mockServerContainer.getHost(),
                        mockServerContainer.getServerPort()
                );
        registry.add("swiyu.status-registry.api-url", mockServerContainer::getEndpoint);
        registry.add("swiyu.status-registry.token-url", mockServerContainer::getEndpoint);
    }

    @BeforeEach
    void setUp() {
        statusListTestHelper = new StatusListTestHelper(mvc, objectMapper);
    }

    /**
     * Test for when everything goes well, from initializing the status list and creating offers up to receiving the VC.
     * This flow does not use deferred issuance.
     * For details see <a href="https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#name-pre-authorized-code-flow">OID4VCI 1.0 Spec</a>
     */
    @Test
    void preauthorizedCodeFlow_thenSuccess() throws JacksonException {

        var statusListEntry = statusListTestHelper.buildStatusListEntry();
        var statusListEntryString = mapper.writeValueAsString(statusListEntry);

        doReturn("invalidAccessToken").doReturn("refreshedAccessToken")
                .when(statusRegistryTokenService).getAccessToken();
        doReturn("refreshedAccessToken").when(statusRegistryTokenService).refreshAccessToken("invalidAccessToken");

        mockServerClient
                .when(
                        new HttpRequest()
                                .withMethod("POST")
                                .withHeader("Authorization", "bearer invalidAccessToken")
                                .withPath("/api/v1/status/business-entities/%s/status-list-entries/".formatted(swiyuProperties.businessPartnerId()))
                )
                .respond(
                        HttpResponse.response()
                                .withStatusCode(401)
                );

        mockServerClient
                .when(
                        new HttpRequest()
                                .withMethod("POST")
                                .withHeader("Authorization", "bearer refreshedAccessToken")
                                .withPath("/api/v1/status/business-entities/%s/status-list-entries/".formatted(swiyuProperties.businessPartnerId()))
                )
                .respond(
                        HttpResponse.response()
                                .withStatusCode(200)
                                .withHeader("Content-Type", "application/json")
                                .withBody(statusListEntryString)
                );

        mockServerClient
                .when(
                        new HttpRequest()
                                .withHeader("Authorization", "bearer refreshedAccessToken")
                                .withMethod("PUT")
                                .withPath("/api/v2/status/business-entities/%s/status-list-entries/%s".formatted(swiyuProperties.businessPartnerId(), statusListEntry.getId()))
                )
                .respond(
                        HttpResponse.response()
                                .withStatusCode(200)
                                .withHeader("Content-Type", "application/json")
                );

        // ---------------------
        // -- Business Issuer --
        // ---------------------
        // First we have to create a status list
        final StatusListDto statusListDto = assertDoesNotThrow(() -> statusListTestHelper.createStatusList(
                1000,
                // Space for 1000 entries; length / batch size is how many VCs we can store in the status list
                null,
                2,
                // 2 Bits for having the states issue, revoke and suspend (and one unused state)
                null,
                null,
                null,
                null));
        // We will need the status list uri as identifier to indicate which status list will be used a VC we create
        var statusListUri = statusListDto.getStatusRegistryUrl();
        var credentialSubjectData = getUniversityCredentialSubjectData();
        // Validate Input Data to ensure later tests do not fail due to changed input conditions
        assertThat(credentialSubjectData).as("Data contains a field additional_courses")
                .containsKey("additional_courses").extractingByKey("additional_courses")
                .as("additional_courses must be null for later tests").isNull();
        // Now that we have a status list we can create credential offers to issue VCs
        var createRequestBody = assertDoesNotThrow(() -> objectMapper.writeValueAsString(CreateCredentialOfferRequestDto.builder()
                // Select the entry from issuer metadata (in this test case the example_issuer_metadata.json)
                .metadataCredentialSupportedId(List.of("university_example_sd_jwt"))
                // The credential subject data must be matching the claims we publicize that we will issue
                .credentialSubjectData(credentialSubjectData)
                .statusLists(List.of(statusListUri))
                .transactionCodeConfig(TransactionCodeConfigDto.builder()
                        .useTransactionCode(true)
                        .build())
                .build()));

        MvcResult createCredentialOfferResult = assertDoesNotThrow(() -> mvc.perform(post(CREDENTIAL_MANAGEMENT_BASE_URL).contentType(
                                MediaType.APPLICATION_JSON)
                        .content(createRequestBody))
                .andExpect(status().isOk())
                .andReturn());
        var createCredentialOfferResponse = assertDoesNotThrow(() -> objectMapper.readValue(createCredentialOfferResult.getResponse()
                .getContentAsString(), CredentialWithDeeplinkResponseDto.class));
        var deeplink = createCredentialOfferResponse.getOfferDeeplink();
        assertThat(deeplink).as("Deep link is required by the wallet.")
                .isNotBlank()
                .as("A pre-authorized code is used to authenticate and identify the wallet's call")
                .contains("pre-authorized_code");
        // The management ID is used by the business issuer to set status and re-identify the offer in callbacks
        var vcManagementId = createCredentialOfferResponse.getManagementId();
        assertThat(vcManagementId).as("Management Id is used to reidentify the VC in future calls")
                .isNotNull();

        var txCode = createCredentialOfferResponse.getTxCode();

        // We can now pass the deeplink in some form to the wallet. This could be via QR-Code or even an SMS

        // ------------
        // -- Wallet --
        // ------------
        // The deeplink the wallet receives is url encoded
        // Example:
        // swiyu://?credential_offer=%7B%22grants%22%3A%7B%22urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Apre-authorized_code%22%3A%7B%22pre-authorized_code%22%3A%224856e65a-775d-4356-bf47-cb9920f64495%22%7D%7D%2C%22version%22%3A%221.0%22%2C%22credential_issuer%22%3A%22http%3A%2F%2Flocalhost%3A8080%2Ftest%2F%22%2C%22credential_configuration_ids%22%3A%5B%22university_example_sd_jwt%22%5D%7D
        var parsedDeeplink = assertDoesNotThrow(() -> new URI(deeplink));
        assertThat(parsedDeeplink.getScheme()).as("The swiyu wallet expects the deeplink to have the correct scheme")
                .isEqualTo("swiyu");
        var credentialOffer = new URIBuilder(parsedDeeplink).getFirstQueryParam("credential_offer");
        assertThat(credentialOffer).isNotNull().as("Offer has the value credential_offer");

        // For more details what to see in the offer see 4.1.1 Credential Offer Parameters
        // https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-4.1.1
        var parsedOffer = assertDoesNotThrow(
                () -> objectMapper.readValue(credentialOffer.getValue(), Map.class));

        // We have the grant offer type
        assertThat((Map<String, Object>) parsedOffer.get("grants")).containsKey(
                "urn:ietf:params:oauth:grant-type:pre-authorized_code");
        var preAuthCode = assertDoesNotThrow(() -> ((Map) ((Map) parsedOffer.get("grants")).get(
                "urn:ietf:params:oauth:grant-type:pre-authorized_code")).get("pre-authorized_code")).toString();
        assertThat(preAuthCode).isNotBlank();
        // The transaction code configuration is part of the offer so the wallet can render the input correctly
        var txCodeObject = assertDoesNotThrow(() -> (Map<String, Object>) ((Map) ((Map) parsedOffer.get("grants")).get(
                "urn:ietf:params:oauth:grant-type:pre-authorized_code")).get("tx_code"));
        assertThat(txCodeObject)
                .as("The default transaction code input mode must be forwarded to the wallet")
                .containsEntry("input_mode", TransactionCodeConfigDto.INPUT_MODE_NUMERIC)
                .containsEntry("length", 6);
        // We can also see what the issuer is offering us
        var offeredCredentialIds = assertDoesNotThrow(() -> ((List<String>) parsedOffer.get(
                "credential_configuration_ids")));

        var issuerUri = assertDoesNotThrow(() -> new URI(parsedOffer.get("credential_issuer")
                        .toString()
                        .replaceAll("/+$", "")),
                "The wallet will need the credential_issuer as base URL for all the well known calls");
        var baseIssuerUri = issuerUri.toString()
                .replace(issuerUri.getPath(), "");

        var issuerUriPath = assertDoesNotThrow(() -> new URI(parsedOffer.get("credential_issuer").toString()).getPath());

        // Next the wallet wants to fetch the well-known endpoints
        var openidConfigResponse = assertDoesNotThrow(() -> mvc.perform(get(
                        "%s/.well-known/oauth-authorization-server".formatted(issuerUriPath))
                        .accept("application/jwt"))
                .andExpect(status().isOk())
                .andReturn());

        //
        var issuerPublicKey = assertDoesNotThrow(() -> JWK.parseFromPEMEncodedObjects(sdjwtProperties.getPrivateKey()).toECKey().toECPublicKey());
        var issuerSignatureVerifier = assertDoesNotThrow(() -> new ECDSAVerifier(issuerPublicKey));
        var oauthConfigJwt = assertDoesNotThrow(() -> SignedJWT.parse(openidConfigResponse.getResponse()
                .getContentAsString()), "Well Known data should be a parsable JWT");
        assertDoesNotThrow(() -> oauthConfigJwt.verify(issuerSignatureVerifier), "Signed Metadata must have a valid signature");
        var oauthConfig = assertDoesNotThrow(() -> objectMapper.readValue(oauthConfigJwt.getPayload().toString(),
                OAuthAuthorizationServerMetadataDto.class));
        assertThat(oauthConfig.issuer()).isEqualTo(issuerUri.toString());

        var issuerMetadataResponse = assertDoesNotThrow(() -> mvc.perform(get(
                        "%s/.well-known/openid-credential-issuer".formatted(issuerUriPath))
                        .accept("application/jwt"))
                .andExpect(status().isOk())
                .andReturn());

        var issuerMetadataJwt = assertDoesNotThrow(() -> SignedJWT.parse(issuerMetadataResponse.getResponse()
                .getContentAsString()), "Well Known data should be a parsable JWT");
        assertDoesNotThrow(() -> issuerMetadataJwt.verify(issuerSignatureVerifier), "Signed Metadata must have a valid signature");

        var issuerMetadata = assertDoesNotThrow(() -> objectMapper.readValue(issuerMetadataJwt.getPayload().toString(),
                IssuerMetadata.class));

        assertThat(issuerMetadata.getCredentialConfigurationSupported()
                .keySet())
                .as("The issuer must declare in its metadata that is offers the credential type offered")
                .containsAll(offeredCredentialIds);
        assertThat(issuerMetadata.getCredentialIssuer()).isEqualTo(issuerUri.toString());


        // Fetch the bearer token

        var dpopKey = signingKey("HolderDPoPKey");


        var tokenResponse = assertDoesNotThrow(() -> mvc.perform(post(oauthConfig.token_endpoint()
                                .replace(baseIssuerUri, ""))
                                .header("DPoP", createDpop(
                                        issuerMetadata.getNonceEndpoint(),
                                        "POST",
                                        oauthConfig.token_endpoint(),
                                        null,
                                        dpopKey
                                )).contentType(MediaType.APPLICATION_FORM_URLENCODED_VALUE)
                                .param("grant_type", "urn:ietf:params:oauth:grant-type:pre-authorized_code")
                                .param("tx_code", txCode)
                                .param("pre-authorized_code", preAuthCode))
                        .andExpect(status().isOk())
                        .andReturn(),
                "Should be able to successfully request token using token endpoint from well-known uri"
        );
        var oauthTokenResponse = assertDoesNotThrow(() -> objectMapper.readValue(tokenResponse.getResponse()
                .getContentAsString(), OAuthTokenDto.class));
        assertThat(oauthTokenResponse.getAccessToken()).isNotBlank();


        // TODO Currently we only support a single VC type, this should be expanded
        var offeredVCConfiguration = issuerMetadata.getCredentialConfigurationById(offeredCredentialIds.getFirst());
        var proofTypes = offeredVCConfiguration.getProofTypesSupported();
        assertThat(proofTypes)
                .as("proof_types_supported indicates if the wallest must send holder binding proofs (and the VC being bound to a private key owned by the wallet)")
                .isNotNull()
                .containsKey("jwt");
        assertThat(issuerMetadata.getNonceEndpoint()).isNotBlank();


        // To create the holder binding proof we need a key pair
        var holderBindingKeys = IntStream.range(0, issuerMetadata.getIssuanceBatchSize())
                .boxed()
                .map(i -> signingKey("HolderBindingKey#%s".formatted(
                        i)))
                .toList();
        var holderEncryptionKeys = encryptionKey("HolderEncryptionKey");

        var holderBindingJwts = holderBindingKeys.stream()
                .map(holderBindingKey -> createHolderBindingJwt(holderBindingKey, baseIssuerUri, issuerMetadata))
                .map(SignedJWT::serialize)
                .toList();

        var credentialRequestDto = new CreateCredentialRequestDto(
                offeredCredentialIds.getFirst(),
                new ProofsDto(holderBindingJwts),
                new CredentialResponseEncryptionDto(
                        holderEncryptionKeys.toPublicJWK()
                                .toJSONObject(),
                        issuerMetadata.getResponseEncryption()
                                .getEncValuesSupported()
                                .getFirst()
                )
        );
        var requestEncryption = issuerMetadata.getRequestEncryption();
        assertThat(requestEncryption).as("Credential Request Encryption to protect holder binding proofs")
                .isNotNull();
        assertThat(requestEncryption.getJwks()).isNotEmpty();
        assertThat(requestEncryption.getEncValuesSupported()).isNotEmpty()
                .contains(EncryptionMethod.A256GCM.getName());
        var requestJwks = assertDoesNotThrow(() -> JWKSet.parse(requestEncryption.getJwks()));
        // Currently we only support a single EC key, so we can cheat here
        var issuerEncryptionKey = requestJwks.getKeys()
                .getFirst();
        var encryptedCredentialRequest = assertDoesNotThrow(() -> new EncryptedJWT(new JWEHeader.Builder(JWEAlgorithm.ECDH_ES,
                EncryptionMethod.A256GCM).keyID(issuerEncryptionKey.getKeyID())
                .compressionAlgorithm(CompressionAlgorithm.DEF)
                .build(),
                JWTClaimsSet.parse(objectMapper.writeValueAsString(credentialRequestDto))));
        assertDoesNotThrow(() -> encryptedCredentialRequest.encrypt(new ECDHEncrypter(issuerEncryptionKey.toECKey())));

        // Request the Credential with an encrypted credential request
        var credentialResponse = assertDoesNotThrow(() -> mvc.perform(post(issuerMetadata.getCredentialEndpoint()
                        .replace(baseIssuerUri, ""))
                        .header("Authorization", "bearer " + oauthTokenResponse.getAccessToken())
                        .header("SWIYU-API-Version", "2")
                        .header("DPoP", createDpop(
                                issuerMetadata.getNonceEndpoint(),
                                "POST",
                                issuerMetadata.getCredentialEndpoint(),
                                oauthTokenResponse.getAccessToken(),
                                dpopKey
                        ))
                        .contentType("application/jwt") // Content Type for encrypted request
                        .content(encryptedCredentialRequest.serialize())
                )
                .andExpect(status().isOk())
                .andReturn());
        assertThat(credentialResponse.getResponse()
                .getContentType()).as(
                        "The contents of the message MUST be encoded as a JWT as described in [RFC7519]. The media type MUST be set to application/jwt.")
                .isEqualTo("application/jwt");
        var credentialResponseJwt = assertDoesNotThrow(() -> EncryptedJWT.parse(credentialResponse.getResponse()
                .getContentAsString()));
        assertDoesNotThrow(() -> credentialResponseJwt.decrypt(new ECDHDecrypter(holderEncryptionKeys.toECKey())));
        var credentialResponseDto = assertDoesNotThrow(() -> objectMapper.readValue(credentialResponseJwt.getJWTClaimsSet()
                        .toString(),
                CredentialResponseDto.class));
        assertThat(credentialResponseDto.credentials()).as(
                        "The flow is not deferred, the credentials should be directly returned")
                .hasSize(issuerMetadata.getIssuanceBatchSize());
        var verifiableCredentialClaims = credentialResponseDto.credentials()
                .stream()
                .map(CredentialObjectDto::credential)
                .map(rawSdJwt -> rawSdJwt.split("~")[0])
                .map(rawJwt -> assertDoesNotThrow(() -> SignedJWT.parse(rawJwt)))
                .map(signedJwt -> assertDoesNotThrow(signedJwt::getJWTClaimsSet))
                .toList();
        var statusIndexes = verifiableCredentialClaims.stream()
                .map(claimSet -> (Map<String, Map<String, Object>>) claimSet.getClaim("status"))
                .map(statusToken -> statusToken.get("status_list")
                        .get("idx")
                        .toString())
                .distinct()
                .toList();
        assertThat(statusIndexes).hasSize(issuerMetadata.getIssuanceBatchSize());

        var holderBindings = verifiableCredentialClaims.stream()
                .map(claimSet -> claimSet.getClaim("cnf"))
                .map(cnf -> assertDoesNotThrow(() -> objectMapper.writeValueAsString(cnf)))
                .distinct()
                .toList();
        assertThat(holderBindings).hasSize(issuerMetadata.getIssuanceBatchSize());

        var vcParts = Arrays.stream(credentialResponseDto.credentials().getFirst().credential().split("~")).toList();
        var selectiveDisclosures = vcParts.subList(1, vcParts.size()).stream()
                .map(c -> new String(Base64.getUrlDecoder().decode(c))) // Selective Disclosures are Base64 URL Encoded
                .map(c -> mapper.readValue(c, List.class)).toList(); // Simple selective disclosures are shaped like ["salt", "key", "value"]
        var nullValueDisclosure = assertThat(selectiveDisclosures.stream().filter(c -> c.contains("additional_courses")).findFirst())
                .as("Test Data specify that claim additional courses  credential subject data is added with value null it should still be added to the VC and disclosures").isPresent().get().actual();
        assertThat(nullValueDisclosure).as("salt, key and value are 3 values").hasSize(3)
                .as("Credential Subject gave null as value for additional_courses").element(2).isNull();

        // As Business Issuer we should be able to get some information from management endpoints
        MvcResult managementInfoResponse = assertDoesNotThrow(() -> mvc.perform(get(CREDENTIAL_MANAGEMENT_BASE_URL + "/" + vcManagementId).contentType(
                                MediaType.APPLICATION_JSON)
                        .content(createRequestBody))
                .andExpect(status().isOk())
                .andReturn());
        var managementInfo = assertDoesNotThrow(() -> objectMapper.readValue(managementInfoResponse.getResponse().getContentAsString(), CredentialManagementDto.class));
        assertThat(managementInfo.dpopKey())
                .as("DPoP was used and the public key should be present")
                .isNotEmpty();
        for (var offerInfo : managementInfo.credentialOffers()) {
            assertThat(offerInfo.vcHashes())
                    .as("VC Hashes should be present in response, to be able to trace misuses")
                    .isNotEmpty();
        }
    }

    private String createDpop(String nonceEndpoint, String httpMethod, String httpUri, String accessToken, ECKey dpopKey) {
        // Fetch a fresh nonce
        var nonceResponse = assertDoesNotThrow(() -> mvc.perform(post(nonceEndpoint))
                .andExpect(status().isOk())
                .andReturn());
        String dpopNonce = nonceResponse.getResponse().getHeader("DPoP-Nonce");
        return DemonstratingProofOfPossessionTestUtil.createDPoPJWT(httpMethod, httpUri, accessToken, dpopKey, dpopNonce);
    }

    @NotNull
    private SignedJWT createHolderBindingJwt(ECKey holderBindingKey,
                                             String baseIssuerUri,
                                             IssuerMetadata issuerMetadata) {
        // We need a fresh nonce for the holder binding proofs
        var nonceResponse = assertDoesNotThrow(() -> mvc.perform(post(issuerMetadata.getNonceEndpoint()
                                .replace(baseIssuerUri, "")))
                        .andExpect(status().isOk())
                        .andReturn(),
                "Should be able to successfully request token using token endpoint from well-known uri"
        );
        // Note: This is a self-contained nonce and therefore has an expiry date
        var nonce = assertDoesNotThrow(() -> objectMapper.readValue(nonceResponse.getResponse()
                .getContentAsString(), NonceResponseDto.class))
                .nonce();
        // For more details about proofs see
        // https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#appendix-F.1
        var holderBindingJwt = new SignedJWT(
                new JWSHeader.Builder(
                        JWSAlgorithm.ES256)
                        .type(new JOSEObjectType("openid4vci-proof+jwt"))
                        .jwk(holderBindingKey.toPublicJWK())
                        .build(),
                new JWTClaimsSet.Builder()
                        .audience(issuerMetadata.getCredentialIssuer())
                        .issueTime(new Date())
                        .claim("nonce", nonce)
                        .build()
        );
        assertDoesNotThrow(() -> holderBindingJwt.sign(new ECDSASigner(holderBindingKey)),
                "Singing the wallet holder binding proof with the wallet key");
        return holderBindingJwt;
    }
}