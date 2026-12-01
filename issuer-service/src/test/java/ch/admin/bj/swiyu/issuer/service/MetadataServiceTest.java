package ch.admin.bj.swiyu.issuer.service;

import ch.admin.bj.swiyu.dpop.DpopConstants;
import ch.admin.bj.swiyu.issuer.common.config.ApplicationProperties;
import ch.admin.bj.swiyu.issuer.common.config.SdjwtProperties;
import ch.admin.bj.swiyu.issuer.common.exception.ConfigurationException;
import ch.admin.bj.swiyu.issuer.common.exception.ResourceGoneException;
import ch.admin.bj.swiyu.issuer.common.profile.SwissProfileVersions;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.ConfigurationOverride;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.CredentialManagement;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.CredentialOffer;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.CredentialOfferMetadata;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.CredentialOfferStatusType;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.CredentialStatusManagementType;
import ch.admin.bj.swiyu.issuer.domain.openid.metadata.CredentialConfiguration;
import ch.admin.bj.swiyu.issuer.domain.openid.metadata.IssuerMetadata;
import ch.admin.bj.swiyu.issuer.dto.oid4vci.OAuthAuthorizationServerMetadataDto;
import ch.admin.bj.swiyu.issuer.service.credential.OpenIdIssuerConfiguration;
import ch.admin.bj.swiyu.issuer.service.enc.JweService;
import ch.admin.bj.swiyu.issuer.service.management.CredentialManagementService;
import ch.admin.bj.swiyu.issuer.service.offer.CredentialOfferValidationService;
import ch.admin.bj.swiyu.issuer.service.persistence.CredentialPersistenceService;
import ch.admin.bj.swiyu.issuer.service.statuslist.StatusListOrchestrator;
import ch.admin.bj.swiyu.jwssignatureservice.factory.strategy.KeyStrategyException;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import tools.jackson.databind.ObjectMapper;

import java.util.*;
import java.util.stream.Stream;

import static org.assertj.core.api.AssertionsForClassTypes.assertThat;
import static org.assertj.core.api.AssertionsForClassTypes.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class MetadataServiceTest {
    private final String externalUrl = "http://localhost:8080";
    private final String issuerId = "did:example:issuer";

    private OpenIdIssuerConfiguration openIdIssuerConfiguration;
    private CredentialManagementService credentialManagementService;
    private JwsSignatureFacade jwsSignatureFacade;
    private SdjwtProperties sdjwtProperties;
    private JweService jweService;
    private MetadataService metadataService;
    private ConfigurationOverride override;
    private ApplicationProperties applicationProperties;
    private IssuerMetadata defaultTestIssuerMetadata;

    /**
     * Provides every state in which the tenant metadata is no longer available.
     * EXPIRED and CANCELLED are terminal offer states, while REVOKED is tracked on the
     * credential management of an issued offer.
     */
    static Stream<Arguments> goneCredentialOfferStates() {
        return Stream.of(
                Arguments.of("EXPIRED", CredentialOfferStatusType.EXPIRED, CredentialStatusManagementType.INIT),
                Arguments.of("CANCELLED", CredentialOfferStatusType.CANCELLED, CredentialStatusManagementType.INIT),
                Arguments.of("REVOKED", CredentialOfferStatusType.ISSUED, CredentialStatusManagementType.REVOKED)
        );
    }

    @BeforeEach
    void setUp() {
        openIdIssuerConfiguration = mock(OpenIdIssuerConfiguration.class);
        credentialManagementService = mock(CredentialManagementService.class);
        jwsSignatureFacade = mock(JwsSignatureFacade.class);
        sdjwtProperties = mock(SdjwtProperties.class);
        applicationProperties = mock(ApplicationProperties.class);
        jweService = mock(JweService.class);

        defaultTestIssuerMetadata = IssuerMetadata.builder()
                .credentialIssuer(externalUrl)
                .profileVersion(SwissProfileVersions.ISSUANCE_PROFILE_VERSION)
                .credentialConfigurationSupported(new HashMap<>(Map.of("test", CredentialConfiguration.builder().vct("testvct").build())))
                .build();
        when(jweService.issuerMetadataWithEncryptionOptions()).thenReturn(defaultTestIssuerMetadata);

        // ObjectMapper not needed for tested methods here
        metadataService = new MetadataService(openIdIssuerConfiguration, credentialManagementService, jwsSignatureFacade, jweService, sdjwtProperties, applicationProperties, new ObjectMapper(), Optional.empty());

        override = new ConfigurationOverride(null, null, null, null);
        when(applicationProperties.getIssuerId()).thenReturn(issuerId);
        when(applicationProperties.getExternalUrl()).thenReturn(externalUrl);
    }

    @Test
    void getUnsignedIssuerMetadata_returnsMap() {
        IssuerMetadata result = metadataService.getUnsignedIssuerMetadata();

        assertNotNull(result);
        assertEquals(defaultTestIssuerMetadata, result);
    }

    @Test
    void getSignedIssuerMetadata_successfulSigning_returnsJwt() throws Exception {
        UUID tenantId = UUID.randomUUID();
        when(credentialManagementService.getConfigurationOverrideByTenantId(tenantId)).thenReturn(override);

        JWSSigner signer = createDummySigner();
        when(jwsSignatureFacade.createSigner(sdjwtProperties, override)).thenReturn(signer);

        String jwtStr = metadataService.getSignedIssuerMetadata(tenantId);
        assertNotNull(jwtStr);

        SignedJWT parsed = SignedJWT.parse(jwtStr);
        assertEquals(issuerId, parsed.getJWTClaimsSet().getIssuer());
    }

    @Test
    void getSignedIssuerMetadata_throwsConfigurationException_onKeyStrategyError() throws KeyStrategyException {
        UUID tenantId = UUID.randomUUID();
        when(credentialManagementService.getConfigurationOverrideByTenantId(tenantId)).thenReturn(override);
        when(jwsSignatureFacade.createSigner(sdjwtProperties, override)).thenThrow(new KeyStrategyException("bad", null));

        assertThrows(ConfigurationException.class, () -> metadataService.getSignedIssuerMetadata(tenantId));
    }

    @Test
    void getSignedIssuerMetadata_throwsConfigurationException_onJoseException() throws Exception {
        UUID tenantId = UUID.randomUUID();

        when(jweService.issuerMetadataWithEncryptionOptions()).thenReturn(
                IssuerMetadata.builder()
                        .credentialConfigurationSupported(new HashMap<>(Map.of("test", CredentialConfiguration.builder().vct("testvct").build()))).build());
        when(credentialManagementService.getConfigurationOverrideByTenantId(tenantId)).thenReturn(override);

        JWSSigner signer = mock(JWSSigner.class);
        when(signer.sign(any(), any())).thenThrow(new JOSEException("bad"));
        when(jwsSignatureFacade.createSigner(sdjwtProperties, override)).thenReturn(signer);

        assertThrows(ConfigurationException.class, () -> metadataService.getSignedIssuerMetadata(tenantId));
    }

    @Test
    void getSignedOAuthAuthorizationServerMetadata_successfulSigning_returnsJwt() throws Exception {
        UUID tenantId = UUID.randomUUID();
        var oidConfig = new OAuthAuthorizationServerMetadataDto(externalUrl, "token_endpoint", null, null, null);
        when(openIdIssuerConfiguration.getOpenIdConfiguration()).thenReturn(oidConfig);
        when(credentialManagementService.getConfigurationOverrideByTenantId(tenantId)).thenReturn(override);

        MetadataService svc = new MetadataService(openIdIssuerConfiguration, credentialManagementService, jwsSignatureFacade, jweService, sdjwtProperties, applicationProperties, new ObjectMapper(), Optional.empty());

        JWSSigner signer = createDummySigner();
        when(jwsSignatureFacade.createSigner(sdjwtProperties, override)).thenReturn(signer);

        String jwt = svc.getSignedOAuthAuthorizationServerMetadata(tenantId);
        assertNotNull(jwt);
        SignedJWT parsed = SignedJWT.parse(jwt);
        // Constructing the expected tenant's credential issuer identifier
        String credentialIssuerIdentifier = String.format("%s/%s", externalUrl, tenantId);
        assertEquals(credentialIssuerIdentifier, parsed.getJWTClaimsSet().getSubject(), "Subject claim must be the credential issuer identifier");
        assertEquals(credentialIssuerIdentifier, parsed.getJWTClaimsSet().getStringClaim("issuer"), "Issuer claim must be the credential issuer identifier");
        assertThat(parsed.getJWTClaimsSet().getIssuer()).as("Issuer must be the issuer's did").isEqualTo(issuerId);
        assertEquals("token_endpoint", parsed.getJWTClaimsSet().getStringClaim("token_endpoint"));
    }

    @Test
    void getUnsignedOAuthAuthorizationServerMetadata_shouldReturnEnrichedConfiguration() {
        var baseConfig = new OAuthAuthorizationServerMetadataDto(
                externalUrl,
                "token_endpoint",
                null, null, null
        );

        when(openIdIssuerConfiguration.getOpenIdConfiguration()).thenReturn(baseConfig);

        var svc = new MetadataService(
                openIdIssuerConfiguration,
                credentialManagementService,
                jwsSignatureFacade,
                jweService,
                sdjwtProperties,
                applicationProperties,
                new ObjectMapper(),
                Optional.empty()
        );

        var result = svc.getUnsignedOAuthAuthorizationServerMetadata();

        assertNotNull(result);
        assertEquals(SwissProfileVersions.ISSUANCE_PROFILE_VERSION, result.profile_version());
        assertEquals(DpopConstants.SUPPORTED_ALGORITHMS, result.dpop_signing_alg_values_supported());
        assertTrue(result.preauthorized_grant_anonymous_access_supported());
    }

    @Test
    void getMetadata_whenOverriding_shouldNotAlterDefault() {
        // Test that when using Metadata override is used that the default values are not overridden
        final String overrideMetadataUri = "externalUrl";
        final String overrideMetadataUriIntegrity = "sha256-externalUrlIntegrity";
        UUID defaultTenant = UUID.randomUUID();
        UUID overrideTenant = UUID.randomUUID();
        when(credentialManagementService.getCredentialOfferByTenantId(defaultTenant)).thenReturn(null);
        when(credentialManagementService.getCredentialOfferByTenantId(overrideTenant)).thenReturn(CredentialOffer.builder()
                .metadataCredentialSupportedId(List.of("test"))
                .credentialMetadata(CredentialOfferMetadata.builder()
                        .vctMetadataUri(overrideMetadataUri)
                        .vctMetadataUriIntegrity(overrideMetadataUriIntegrity)
                        .build())
                .build()
        );

        var initialConfig = metadataService.getUnsignedIssuerMetadata(defaultTenant).getCredentialConfigurationById("test");
        assertThat(initialConfig.getVctMetadataUri()).as("Has no value set").isNull();
        assertThat(initialConfig.getVctMetadataUriIntegrity()).as("Has no value set").isNull();
        var overrideConfig = metadataService.getUnsignedIssuerMetadata(overrideTenant).getCredentialConfigurationById("test");
        assertThat(overrideConfig.getVctMetadataUri()).as("Override is used").isEqualTo(overrideMetadataUri);
        assertThat(overrideConfig.getVctMetadataUriIntegrity()).as("Override is used").isEqualTo(overrideMetadataUriIntegrity);
        var secondDefaultConfig = metadataService.getUnsignedIssuerMetadata(defaultTenant).getCredentialConfigurationById("test");
        assertThat(secondDefaultConfig.getVctMetadataUri()).as("Has no value set and was not altered by override").isNull();
        assertThat(secondDefaultConfig.getVctMetadataUriIntegrity()).as("Has no value set and was not altered by override").isNull();
    }

    @Test
    void getSignedIssuerMetadataWithTS_successfulSigning_returnsJwt() throws Exception {
        // ---------- arrange ----------


        // Use a real ES256 signer (the same helper used in other tests)
        JWSSigner signer = createDummySigner();
        when(jwsSignatureFacade.createSigner(sdjwtProperties, override))
                .thenReturn(signer);

        // ---------- act ----------
        String jwt = metadataService.getSignedIssuerMetadataWithTS();

        // ---------- assert ----------
        assertThat(jwt).isNotNull();

        SignedJWT parsed = SignedJWT.parse(jwt);

        // subject (and credential_issuer) must contain the tenant id
        assertThat(parsed.getJWTClaimsSet().getSubject())
                .as("Subject claim must be credential issuer url")
                .isEqualTo(externalUrl);

        // issuer claim comes from the global ApplicationProperties (no override supplied)
        assertThat(parsed.getJWTClaimsSet().getIssuer())
                .as("Issuer claim must be the global issuer DID")
                .isEqualTo(issuerId);
    }

    @Test
    void getSignedIssuerMetadataWithTS_throwsConfigurationException_onSigningError() throws Exception {
        // ---------- arrange ----------

        // Mock a signer that fails when sign() is called
        JWSSigner failingSigner = mock(JWSSigner.class);
        when(failingSigner.sign(any(), any()))
                .thenThrow(new JOSEException("simulated signing failure"));
        when(jwsSignatureFacade.createSigner(sdjwtProperties, override))
                .thenReturn(failingSigner);

        // ---------- act & assert ----------
        assertThatThrownBy(() -> metadataService.getSignedIssuerMetadataWithTS())
                .as("JOSEException during signing should be wrapped in a ConfigurationException")
                .isInstanceOf(ConfigurationException.class);
    }

    /**
     * Verifies that the signed OAuth authorization server metadata is not served once the
     * tenant's credential offer reached a terminal state, i.e. that the
     * {@link ResourceGoneException} raised while resolving the offer is propagated.
     */
    @ParameterizedTest(name = "offer state {0}")
    @MethodSource("goneCredentialOfferStates")
    void getSignedOAuthAuthorizationServerMetadata_throwsResourceGoneException_whenTenantOfferIsGone(
            String state, CredentialOfferStatusType offerStatus, CredentialStatusManagementType managementStatus) {
        var tenantId = UUID.randomUUID();
        var svc = createTestMetadataServiceForOffer(createCredentialOfferInState(offerStatus, managementStatus));

        assertThatThrownBy(() -> svc.getSignedOAuthAuthorizationServerMetadata(tenantId))
                .as("state %s must be reported as gone", state)
                .isInstanceOf(ResourceGoneException.class)
                .hasMessageContaining(tenantId.toString())
                .hasMessageContaining("no longer available");
    }

    /**
     * Verifies that the tenant issuer metadata with trust statements is not served once the
     * tenant's credential offer reached a terminal state, i.e. that the
     * {@link ResourceGoneException} raised while resolving the offer is propagated.
     */
    @ParameterizedTest(name = "offer state {0}")
    @MethodSource("goneCredentialOfferStates")
    void getSignedIssuerMetadataWithTS_throwsResourceGoneException_whenTenantOfferIsGone(
            String state, CredentialOfferStatusType offerStatus, CredentialStatusManagementType managementStatus) {
        var tenantId = UUID.randomUUID();
        var svc = createTestMetadataServiceForOffer(createCredentialOfferInState(offerStatus, managementStatus));

        assertThatThrownBy(() -> svc.getSignedIssuerMetadataWithTS(tenantId))
                .as("state %s must be reported as gone", state)
                .isInstanceOf(ResourceGoneException.class)
                .hasMessageContaining(tenantId.toString())
                .hasMessageContaining("no longer available");
    }

    /**
     * Builds a {@link MetadataService} backed by a real {@link CredentialManagementService} whose
     * persistence layer returns the given offer. This exercises the production code that raises the
     * {@link ResourceGoneException} instead of stubbing the exception on a mock.
     */
    private MetadataService createTestMetadataServiceForOffer(CredentialOffer offer) {
        var persistenceService = mock(CredentialPersistenceService.class);
        when(persistenceService.findCredentialOfferByMetadataTenantId(any())).thenReturn(offer);

        var credentialManagement = new CredentialManagementService(
                mock(IssuerMetadata.class),
                applicationProperties,
                mock(CredentialOfferValidationService.class),
                mock(CredentialStateService.class),
                mock(CredentialOfferExpirationService.class),
                persistenceService,
                mock(StatusListOrchestrator.class),
                new ObjectMapper()
        );

        return new MetadataService(openIdIssuerConfiguration, credentialManagement, jwsSignatureFacade, jweService,
                sdjwtProperties, applicationProperties, new ObjectMapper(), Optional.empty());
    }

    private CredentialOffer createCredentialOfferInState(
            CredentialOfferStatusType offerStatus,
            CredentialStatusManagementType managementStatus) {
        var management = CredentialManagement.builder()
                .id(UUID.randomUUID())
                .credentialManagementStatus(managementStatus)
                .build();

        var offer = CredentialOffer.builder()
                .id(UUID.randomUUID())
                .credentialStatus(offerStatus)
                .metadataCredentialSupportedId(List.of("test"))
                .preAuthorizedCode(UUID.randomUUID())
                .build();
        offer.setCredentialManagement(management);
        return offer;
    }

    private JWSSigner createDummySigner() throws JOSEException {
        ECKey ecJWK = new ECKeyGenerator(Curve.P_256)
                .keyID("123")
                .generate();
        return new ECDSASigner(ecJWK);
    }


}