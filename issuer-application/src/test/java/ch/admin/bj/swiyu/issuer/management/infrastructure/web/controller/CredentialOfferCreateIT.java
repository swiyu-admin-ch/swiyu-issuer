package ch.admin.bj.swiyu.issuer.management.infrastructure.web.controller;

import ch.admin.bj.swiyu.core.status.registry.client.api.StatusB2BApi;
import ch.admin.bj.swiyu.core.status.registry.client.api.StatusB2BV2Api;
import ch.admin.bj.swiyu.core.status.registry.client.invoker.ApiClient;
import ch.admin.bj.swiyu.core.status.registry.client.model.StatusListEntryCreationDto;
import ch.admin.bj.swiyu.issuer.PostgreSQLContainerInitializer;
import ch.admin.bj.swiyu.issuer.common.config.SwiyuProperties;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.*;
import ch.admin.bj.swiyu.issuer.dto.common.ConfigurationOverrideDto;
import ch.admin.bj.swiyu.issuer.dto.credentialoffer.CreateCredentialOfferRequestDto;
import ch.admin.bj.swiyu.issuer.dto.credentialoffer.CredentialOfferDto;
import ch.admin.bj.swiyu.issuer.dto.credentialofferstatus.CredentialStatusTypeDto;
import ch.admin.bj.swiyu.issuer.dto.statuslist.StatusListDto;
import com.google.gson.JsonParser;
import com.jayway.jsonpath.JsonPath;
import org.apache.commons.lang3.RandomStringUtils;
import org.hamcrest.Matchers;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.Mockito;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.transaction.annotation.Transactional;
import org.testcontainers.junit.jupiter.Testcontainers;
import reactor.core.publisher.Mono;
import tools.jackson.databind.ObjectMapper;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.Stream;

import static ch.admin.bj.swiyu.issuer.common.date.DateTimeUtils.ISO8601_FORMAT;
import static ch.admin.bj.swiyu.issuer.oid4vci.test.CredentialOfferTestData.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest()
@Nested
@DisplayName("Create Offer")
@AutoConfigureMockMvc
@Testcontainers
@ActiveProfiles("test")
@ContextConfiguration(initializers = PostgreSQLContainerInitializer.class)
class CredentialOfferCreateIT {

    private static final String BASE_URL = "/management/api/credentials";
    private final ApiClient mockApiClient = Mockito.mock(ApiClient.class);
    @Autowired
    protected SwiyuProperties swiyuProperties;
    protected StatusListTestHelper statusListTestHelper;
    @Autowired
    private ObjectMapper objectMapper;
    @Autowired
    private CredentialOfferRepository credentialOfferRepository;
    @Autowired
    private StatusListRepository statusListRepository;
    @Autowired
    private MockMvc mvc;
    @MockitoBean
    private StatusB2BApi statusBusinessApi;
    @MockitoBean
    private StatusB2BV2Api statusB2BV2Api;
    @Autowired
    private CredentialManagementRepository credentialManagementRepository;

    @BeforeEach
    void setUp() {
        statusListTestHelper = new StatusListTestHelper(mvc, objectMapper);
    }

    @Test
    @Transactional
    void testCreateOffer_thenSuccess() throws Exception {
        String metadataCredentialSupportedId = "test";
        String minPayloadWithEmptySubject = getMinimalPayloadForCredentialSupportedIdTest();

        var test = mvc.perform(post(BASE_URL).contentType(MediaType.APPLICATION_JSON).content(minPayloadWithEmptySubject))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.management_id").isNotEmpty())
                .andExpect(jsonPath("$.offer_deeplink").isNotEmpty())
                .andReturn();

        // CredentialWithDeeplinkResponseDto
        String urlEncodedDeeplink = JsonPath.read(test.getResponse().getContentAsString(), "$.offer_deeplink");
        String managementId = JsonPath.read(test.getResponse().getContentAsString(), "$.management_id");
        String offerId = JsonPath.read(test.getResponse().getContentAsString(), "$.offer_id");

        final Optional<CredentialOffer> newCredentialOpt = credentialOfferRepository.findByIdForUpdate(UUID.fromString(offerId));
        final Optional<CredentialManagement> newMgmtOpt = credentialManagementRepository.findById(UUID.fromString(managementId));

        assertTrue(newCredentialOpt.isPresent());
        assertTrue(newMgmtOpt.isPresent());

        final CredentialOffer newCredential = newCredentialOpt.get();

        assertNotNull(newCredential.getCredentialManagement().getAccessToken());
        assertEquals(1, newCredential.getMetadataCredentialSupportedId().size());
        assertEquals(metadataCredentialSupportedId, newCredential.getMetadataCredentialSupportedId().getFirst());

        // decode deeplink should not throw an exception
        var deeplink = URLDecoder.decode(urlEncodedDeeplink, StandardCharsets.UTF_8);
        var credentialOfferString = deeplink.replace("swiyu://?credential_offer=", "");

        var credentialOffer = objectMapper.readValue(credentialOfferString, CredentialOfferDto.class);
        String preAuthorizedCode = credentialOffer.getGrants().preAuthorizedCode().preAuthCode().toString();
        assertNotSame(preAuthorizedCode, managementId);

        String now = new SimpleDateFormat(ISO8601_FORMAT).format(new Date(new Date().getTime() + 1000));
        String minPayloadWithValidUntil = String.format(
                "{\"metadata_credential_supported_id\": [\"%s\"], \"credential_subject_data\": %s, \"credential_valid_until\" : \"%s\"}",
                metadataCredentialSupportedId, getMinimalCredentialSubjectDataStringForCredentialSupportedIdTest(), now);
        mvc.perform(post(BASE_URL).contentType(MediaType.APPLICATION_JSON).content(minPayloadWithValidUntil))
                .andExpect(status().isOk());
    }

    @Test
    @Transactional
    void testCreateOfferOverrideConfiguration_thenSuccess() throws Exception {
        final String metadataCredentialSupportedId = "test";
        final String expectedCredentialSubjectData = getMinimalCredentialSubjectDataStringForCredentialSupportedIdTest();
        final String issuerDid = "did:example:offer";
        final String verificationMethod = "did:example:offer#key1";
        final String payload = String.format(
                "{\"metadata_credential_supported_id\": [\"%s\"], \"credential_subject_data\": %s, \"configuration_override\":{\"issuer_did\":\"%s\",\"verification_method\":\"%s\"}}",
                metadataCredentialSupportedId, expectedCredentialSubjectData, issuerDid, verificationMethod);

        final MvcResult result = mvc.perform(post(BASE_URL).contentType(MediaType.APPLICATION_JSON).content(payload))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.management_id").isNotEmpty())
                .andExpect(jsonPath("$.offer_deeplink").isNotEmpty())
                .andReturn();

        final UUID mgmtId = UUID.fromString(JsonPath.read(result.getResponse().getContentAsString(), "$.management_id"));
        final UUID offerId = UUID.fromString(JsonPath.read(result.getResponse().getContentAsString(), "$.offer_id"));

        final Optional<CredentialManagement> newMgmtOpt = credentialManagementRepository.findById(mgmtId);
        final Optional<CredentialOffer> newCredentialOpt = credentialOfferRepository.findById(offerId);

        assertTrue(newCredentialOpt.isPresent());
        assertTrue(newMgmtOpt.isPresent());

        final CredentialOffer newCredential = newCredentialOpt.get();

        assertNotNull(newCredential.getCredentialManagement().getAccessToken());
        assertEquals(1, newCredential.getMetadataCredentialSupportedId().size());
        assertEquals(metadataCredentialSupportedId, newCredential.getMetadataCredentialSupportedId().getFirst());
        assertNotNull(newCredential.getOfferData(), "offerData must be persisted");
        assertEquals(expectedCredentialSubjectData, newCredential.getOfferData().get("data").toString(),
                "offerData value must match");
        assertNotNull(newCredential.getConfigurationOverride(), "configurationOverride must be persisted");
        assertEquals(issuerDid, newCredential.getConfigurationOverride().issuerDid());
        assertEquals(verificationMethod, newCredential.getConfigurationOverride().verificationMethod());
    }

    @Test
    void testCreateOffer_InPast_thenFailure() throws Exception {
        String now = "2025-02-25T15:55:11Z";
        String minPayloadWithValidUntil = String.format(
                "{\"metadata_credential_supported_id\": [\"%s\"], \"credential_subject_data\": {\"hello\": \"world\"}, \"credential_valid_until\" : \"%s\"}",
                "test", now);
        mvc.perform(post(BASE_URL).contentType(MediaType.APPLICATION_JSON).content(minPayloadWithValidUntil))
                .andExpect(status().isBadRequest())
                .andExpect(content().string(Matchers.containsString("expired")));
    }

    @Test
    void testCreateOffer_noMilliseconds_thenSuccess() throws Exception {
        String validUntilNoMilliseconds = "3025-02-25T15:55:11Z";
        String minPayloadWithValidUntil = String.format(
                "{\"metadata_credential_supported_id\": [\"%s\"], \"credential_subject_data\": %s, \"credential_valid_until\" : \"%s\"}",
                "test", getMinimalCredentialSubjectDataStringForCredentialSupportedIdTest(), validUntilNoMilliseconds);
        mvc.perform(post(BASE_URL).contentType(MediaType.APPLICATION_JSON).content(minPayloadWithValidUntil))
                .andExpect(status().isOk());
    }

    @Test
    void testCreateOffer_validFrom_after_validUntil_thenBadRequest() throws Exception {
        String validUntilNoMilliseconds = "3025-02-25T15:55:11Z";
        String validFromNoMilliseconds = "4025-02-25T15:55:11Z";
        String minPayloadWithValidUntil = String.format(
                "{\"metadata_credential_supported_id\": [\"%s\"], \"credential_subject_data\": {\"hello\": \"world\"}, \"credential_valid_until\" : \"%s\", \"credential_valid_from\" : \"%s\"}",
                "test", validUntilNoMilliseconds, validFromNoMilliseconds);
        mvc.perform(post(BASE_URL).contentType(MediaType.APPLICATION_JSON).content(minPayloadWithValidUntil))
                .andExpect(status().isBadRequest())
                .andExpect(content().string(Matchers.containsString("Credential would never be valid")));
    }

    @Test
    void testCreateOffer_thenValidationFailure() throws Exception {
        String emptyMetadataId = String.format(
                "{\"metadata_credential_supported_id\": \"%s\", \"credential_subject_data\": {}}", "");

        mvc.perform(post(BASE_URL).contentType(MediaType.APPLICATION_JSON).content(emptyMetadataId))
                .andExpect(status().isBadRequest());

        String emptyCredentialSubject = "{\"metadata_credential_supported_id\": [\"university_example_sd_jwt\"], \"credential_subject_data\": {}}";
        mvc.perform(post(BASE_URL).contentType(MediaType.APPLICATION_JSON).content(emptyCredentialSubject))
                .andExpect(status().isBadRequest());

        String noCredentialSubject = "{\"metadata_credential_supported_id\": [\"university_example_sd_jwt\"], \"credential_subject_data\": null}";

        mvc.perform(post(BASE_URL).contentType(MediaType.APPLICATION_JSON).content(noCredentialSubject))
                .andExpect(status().isBadRequest());

        String invalidValidUntilPattern = String.format(
                "{\"metadata_credential_supported_id\": \"%s\", \"credential_subject_data\": {}, \"credential_valid_until\" : \"2010-01-01T19:23:24.111\"}",
                RandomStringUtils.insecure().next(10));

        mvc.perform(post(BASE_URL).contentType(MediaType.APPLICATION_JSON).content(invalidValidUntilPattern))
                .andExpect(status().isBadRequest());

        // Check Invalid JSON payloads in credential_subject_data
        String invalidValidFromPattern = String.format(
                "{\"metadata_credential_supported_id\": [\"%s\"], \"credential_subject_data\": {}, \"credential_valid_from\" : \"2010-01-01T19:23:24.111\"}",
                RandomStringUtils.insecure().next(10));

        mvc.perform(post(BASE_URL).contentType(MediaType.APPLICATION_JSON).content(invalidValidFromPattern))
                .andExpect(status().isBadRequest());

        String invalidJson = String.format(
                "{\"metadata_credential_supported_id\": [\"%s\"], \"credential_subject_data\": {\"test\"}}",
                RandomStringUtils.insecure().next(10));
        mvc.perform(post(BASE_URL).contentType(MediaType.APPLICATION_JSON).content(invalidJson))
                .andExpect(status().isBadRequest());
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("invalidTxCodeConfigs")
    void testCreateOffer_invalidTxCodeConfig_thenUnprocessableContent(
            String description, String txCodeConfig, String expectedErrorMessage) throws Exception {
        String payload = """
                {
                  "metadata_credential_supported_id": ["test"],
                  "credential_subject_data": %s,
                  "tx_code_config": %s
                }
                """.formatted(getMinimalCredentialSubjectDataStringForCredentialSupportedIdTest(), txCodeConfig);

        mvc.perform(post(BASE_URL)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isUnprocessableContent())
                .andExpect(jsonPath("$.detail")
                        .value("transactionCodeConfig.length: " + expectedErrorMessage));
    }

    private static Stream<Arguments> invalidTxCodeConfigs() {
        return Stream.of(
                Arguments.of("numeric null length",
                        "{\"use_tx_code\": true, \"input_mode\": \"numeric\", \"length\": null}",
                        "The length must be at least 1"),
                Arguments.of("numeric zero length",
                        "{\"use_tx_code\": true, \"input_mode\": \"numeric\", \"length\": 0}",
                        "The length must be at least 1"),
                Arguments.of("numeric negative length",
                        "{\"use_tx_code\": true, \"input_mode\": \"numeric\", \"length\": -1}",
                        "The length must be at least 1"),
                Arguments.of("numeric length 19",
                        "{\"use_tx_code\": true, \"input_mode\": \"numeric\", \"length\": 19}",
                        "The length cannot exceed 18 for transaction codes"),
                Arguments.of("numeric length above 19",
                        "{\"use_tx_code\": true, \"input_mode\": \"numeric\", \"length\": 20}",
                        "The length cannot exceed 18 for transaction codes"),
                Arguments.of("text zero length",
                        "{\"use_tx_code\": true, \"input_mode\": \"text\", \"length\": 0}",
                        "The length must be at least 1"),
                Arguments.of("text negative length",
                        "{\"use_tx_code\": true, \"input_mode\": \"text\", \"length\": -1}",
                        "The length must be at least 1"),
                Arguments.of("text length 19",
                        "{\"use_tx_code\": true, \"input_mode\": \"text\", \"length\": 19}",
                        "The length cannot exceed 18 for transaction codes")
        );
    }

    @Test
    void testCreateOffer_txCodeDescriptionTooLong_thenUnprocessableContent() throws Exception {
        String payload = """
                {
                  "metadata_credential_supported_id": ["test"],
                  "credential_subject_data": %s,
                  "tx_code_config": {"use_tx_code": true, "description": "%s"}
                }
                """.formatted(getMinimalCredentialSubjectDataStringForCredentialSupportedIdTest(), "a".repeat(301));

        mvc.perform(post(BASE_URL)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isUnprocessableContent())
                .andExpect(jsonPath("$.detail",
                        Matchers.containsString("The description must not exceed 300 characters")));
    }

    @Test
    void testGetOfferData_thenSuccess() throws Exception {

        String jsonPayload = getMinimalPayloadForCredentialSupportedIdTest(36000, 37000, null);

        MvcResult result = mvc.perform(post(BASE_URL)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(jsonPayload))
                .andExpect(status().isOk())
                .andReturn();

        String id = JsonPath.read(result.getResponse().getContentAsString(), "$.management_id");

        mvc.perform(get(String.format("%s/%s", BASE_URL, id)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").isNotEmpty())
                .andExpect(jsonPath("$.status").value(CredentialStatusTypeDto.OFFERED.name()))
                .andExpect(jsonPath("$.renewal_request_count").value(0))
                .andExpect(jsonPath("$.renewal_response_count").value(0))
                .andExpect(jsonPath("$.credential_offers").isArray())

                .andExpect(jsonPath("$.credential_offers[0].metadata_credential_supported_id").isArray())
                .andExpect(jsonPath("$.credential_offers[0].credential_metadata").isMap())
                .andExpect(jsonPath("$.credential_offers[0].credential_metadata").isEmpty())
                .andExpect(jsonPath("$.credential_offers[0].holder_jwks").doesNotExist())
                .andExpect(jsonPath("$.credential_offers[0].client_agent_info").doesNotExist())
                .andExpect(jsonPath("$.credential_offers[0].offer_deeplink").isNotEmpty())
                .andExpect(jsonPath("$.credential_offers[0].deferred_offer_expiration_seconds").value(37000));
    }

    @Test
    void testCreateOfferVcMetadata_metadataIntegration_thenSuccess() throws Exception {
        String jsonPayload = """
                {
                  "metadata_credential_supported_id": ["test"],
                  "credential_subject_data": %s,
                  "offer_validity_seconds": 36000,
                  "credential_metadata": {
                    "vct_metadata_uri": "https://example.com/credentials/vct/metadata.json",
                    "vct_metadata_uri#integrity": "sha256-TmHzu3DojO4MFaBXcJ6akg8JY/JWOcDU8PfUViEMYKk="
                  }
                }
                """.formatted(getMinimalCredentialSubjectDataStringForCredentialSupportedIdTest());

        var response = mvc.perform(post(BASE_URL)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(jsonPayload))
                .andExpect(status().isOk())
                .andReturn();

        var responseJson = JsonParser.parseString(response.getResponse().getContentAsString()).getAsJsonObject();

        mvc.perform(get(BASE_URL + "/" + responseJson.get("management_id").getAsString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(jsonPayload))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.credential_offers[0].credential_metadata.vct_metadata_uri").value("https://example.com/credentials/vct/metadata.json"))
                .andExpect(jsonPath("$.credential_offers[0].credential_metadata['vct_metadata_uri#integrity']").value("sha256-TmHzu3DojO4MFaBXcJ6akg8JY/JWOcDU8PfUViEMYKk="))
                .andReturn();
    }

    @Test
    void testCreateOfferVcMetadata_blankUri_thenBadRequest() throws Exception {
        String jsonPayload = """
                {
                  "metadata_credential_supported_id": ["test"],
                  "credential_subject_data": %s,
                  "offer_validity_seconds": 36000,
                  "credential_metadata": {
                    "vct_metadata_uri": ""
                  }
                }
                """.formatted(getMinimalCredentialSubjectDataStringForCredentialSupportedIdTest());

        var response = mvc.perform(post(BASE_URL)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(jsonPayload))
                .andExpect(status().isUnprocessableContent())
                .andReturn();

        var responseJson = JsonParser.parseString(response.getResponse().getContentAsString()).getAsJsonObject();

        assertEquals("Unprocessable Content", responseJson.get("error_description").getAsString());
        assertEquals("credentialMetadata.vctMetadataUri: If provided, vct_metadata_uri must not be blank", responseJson.get("detail").getAsString());
    }

    @ParameterizedTest
    @ValueSource(strings = {"sub", "iss", "nbf", "exp", "iat", "cnf", "vct", "status", "_sd", "_sd_alg", "sd_hash", "..."})
    void testProtectedClaimsInOfferData_thenBadRequest(String claim) throws Exception {
        String jsonPayload = """
                {
                  "metadata_credential_supported_id": ["university_example_sd_jwt"],
                  "credential_subject_data": {
                    "type": "Bachelor Diploma",
                    "name": "Bachelor of Science",
                    "%s": "protected claim"
                  },
                  "offer_validity_seconds": 36000
                }
                """.formatted(claim);

        mvc.perform(post(BASE_URL)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(jsonPayload))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.detail").value("The following claims are not allowed in the credentialSubjectData: [%s]".formatted(claim)))
                .andReturn();
    }

    @Test
    @Transactional
    void testCreateOfferOldAndNewStatusList_thenSuccess() throws Exception {
        final String firstIssuer = "issuer:example:test:first";
        final String secondIssuer = "issuer:example:test:second";

        final StatusListEntryCreationDto firstStatusListEntry = statusListTestHelper.buildStatusListEntry();
        final StatusListEntryCreationDto secondStatusListEntry = statusListTestHelper.buildStatusListEntry();

        when(statusBusinessApi.createStatusListEntry(swiyuProperties.businessPartnerId())).thenReturn(Mono.just(firstStatusListEntry));
        when(statusB2BV2Api.updateStatusListEntry(any(), any(), any())).thenReturn(Mono.empty());
        when(statusBusinessApi.getApiClient()).thenReturn(mockApiClient);
        when(mockApiClient.getBasePath()).thenReturn(firstStatusListEntry.getStatusRegistryUrl());

        final StatusListDto firstStatusListDto = statusListTestHelper.createStatusList(127, "Test purpose", 4, firstIssuer, null, null, null);

        final CreateCredentialOfferRequestDto firstCredential = CreateCredentialOfferRequestDto.builder()
                .metadataCredentialSupportedId(List.of("test"))
                .credentialSubjectData(getMinimalCredentialSubjectDataForCredentialSupportedIdTest())
                .statusLists(List.of(firstStatusListDto.getStatusRegistryUrl()))
                .configurationOverride(new ConfigurationOverrideDto(firstIssuer, null, null, null))
                .build();

        MvcResult result = mvc.perform(post(BASE_URL)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(firstCredential)))
                .andExpect(status().isOk())
                .andReturn();

        final UUID firstCredentialId = UUID.fromString(JsonPath.read(result.getResponse().getContentAsString(), "$.offer_id"));

        when(statusBusinessApi.createStatusListEntry(swiyuProperties.businessPartnerId())).thenReturn(Mono.just(secondStatusListEntry));
        when(statusBusinessApi.getApiClient()).thenReturn(mockApiClient);
        when(mockApiClient.getBasePath()).thenReturn(secondStatusListEntry.getStatusRegistryUrl());

        final StatusListDto secondStatusListDto = statusListTestHelper.createStatusList(255, "Test purpose 2", 2, secondIssuer, null, null, null);

        final CreateCredentialOfferRequestDto secondCredential = CreateCredentialOfferRequestDto.builder()
                .metadataCredentialSupportedId(List.of("test"))
                .credentialSubjectData(getMinimalCredentialSubjectDataForCredentialSupportedIdTest())
                .statusLists(List.of(secondStatusListDto.getStatusRegistryUrl()))
                .configurationOverride(new ConfigurationOverrideDto(secondIssuer, null, null, null))
                .build();

        result = mvc.perform(post(BASE_URL)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(secondCredential)))
                .andExpect(status().isOk())
                .andReturn();

        final UUID secondCredentialId = UUID.fromString(JsonPath.read(result.getResponse().getContentAsString(), "$.offer_id"));

        final CredentialOffer firstCredentialDb = credentialOfferRepository.findByIdForUpdate(firstCredentialId).get();
        final CredentialOffer secondCredentialDb = credentialOfferRepository.findByIdForUpdate(secondCredentialId).get();

        assertNotEquals(firstCredentialId.toString(), secondCredentialId.toString());
        assertNotNull(firstCredentialDb);
        assertEquals(firstIssuer, firstCredentialDb.getConfigurationOverride().issuerDid());
        assertNotNull(secondCredentialDb);
        assertEquals(secondIssuer, secondCredentialDb.getConfigurationOverride().issuerDid());

        final StatusList firstStatusListDb = statusListRepository.findById(firstStatusListDto.getId()).get();
        final StatusList secondStatusListDb = statusListRepository.findById(secondStatusListDto.getId()).get();
        assertNotEquals(firstStatusListDb.getId(), secondStatusListDb.getId());
    }
}
