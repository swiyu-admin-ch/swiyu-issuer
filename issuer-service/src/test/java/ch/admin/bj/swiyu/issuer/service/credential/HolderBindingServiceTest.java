package ch.admin.bj.swiyu.issuer.service.credential;

import ch.admin.bj.swiyu.issuer.common.config.ApplicationProperties;
import ch.admin.bj.swiyu.issuer.common.exception.Oid4vcException;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.CredentialManagement;
import ch.admin.bj.swiyu.issuer.domain.credentialoffer.CredentialOffer;
import ch.admin.bj.swiyu.issuer.domain.openid.credentialrequest.CredentialRequestClass;
import ch.admin.bj.swiyu.issuer.domain.openid.credentialrequest.holderbinding.IssuerSecret;
import ch.admin.bj.swiyu.issuer.domain.openid.credentialrequest.holderbinding.ProofJwt;
import ch.admin.bj.swiyu.issuer.domain.openid.credentialrequest.holderbinding.ProofType;
import ch.admin.bj.swiyu.issuer.domain.openid.credentialrequest.holderbinding.SelfContainedNonce;
import ch.admin.bj.swiyu.issuer.domain.openid.metadata.BatchCredentialIssuance;
import ch.admin.bj.swiyu.issuer.domain.openid.metadata.CredentialConfiguration;
import ch.admin.bj.swiyu.issuer.domain.openid.metadata.IssuerMetadata;
import ch.admin.bj.swiyu.issuer.domain.openid.metadata.SupportedProofType;
import ch.admin.bj.swiyu.issuer.service.MetadataService;
import ch.admin.bj.swiyu.issuer.service.NonceService;
import ch.admin.bj.swiyu.issuer.service.test.TestServiceUtils;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.IntStream;

import static ch.admin.bj.swiyu.issuer.common.exception.CredentialRequestError.INVALID_NONCE;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class HolderBindingServiceTest {

    private final String supportedCredentialId = "this-is-a-supported-credential-id";
    private IssuerMetadata issuerMetadata;
    private NonceService nonceService;
    private HolderBindingService holderBindingService;
    private List<ECKey> holderKeys;
    private CredentialOffer offer;
    private CredentialConfiguration config;
    private CredentialManagement management;
    private KeyAttestationService keyAttestationService;

    @BeforeEach
    void setUp() {
        issuerMetadata = mock(IssuerMetadata.class);
        when(issuerMetadata.getCredentialIssuer()).thenReturn("did:example:issuer");
        OpenIdIssuerConfiguration openIdIssuerConfiguration = mock(OpenIdIssuerConfiguration.class);
        when(openIdIssuerConfiguration.getIssuerMetadata()).thenReturn(issuerMetadata);
        nonceService = mock(NonceService.class);
        keyAttestationService = mock(KeyAttestationService.class);
        ApplicationProperties applicationProperties = mock(ApplicationProperties.class);
        var metadataService = mock(MetadataService.class);
        when(metadataService.getUnsignedIssuerMetadata()).thenReturn(issuerMetadata);
        when(applicationProperties.getAcceptableProofTimeWindowSeconds()).thenReturn(60);
        when(applicationProperties.getNonceLifetimeSeconds()).thenReturn(60);

        offer = mock(CredentialOffer.class);
        management = mock(CredentialManagement.class);
        when(management.getMetadataTenantId()).thenReturn(UUID.fromString("00000000-0000-0000-0000-000000000000"));
        when(offer.getCredentialManagement()).thenReturn(management);
        config = mock(CredentialConfiguration.class);
        when(issuerMetadata.getCredentialConfigurationById(any())).thenReturn(config);

        holderBindingService = new HolderBindingService(
                metadataService, nonceService, keyAttestationService, applicationProperties
        );

        holderKeys = IntStream.range(0, 3).boxed().map(i -> assertDoesNotThrow(() -> new ECKeyGenerator(Curve.P_256)
                .keyUse(KeyUse.SIGNATURE)
                .keyID("Test-Key-" + i)
                .issueTime(new Date())
                .generate())
        ).toList();

        var secret = IssuerSecret.builder().id(UUID.randomUUID()).build();
        when(nonceService.getNonceSecret()).thenReturn(secret);
        when(nonceService.registerNonce(any())).thenReturn(true);
        when(nonceService.invalidateSelfContainedNonce(anyList())).thenReturn(true);
    }

    @Test
    void returnsEmptyListIfNoProofTypesSupported() {
        SupportedProofType proofType = new SupportedProofType();
        proofType.setSupportedSigningAlgorithms(List.of("ES256"));
        when(offer.getMetadataCredentialSupportedId()).thenReturn(List.of(supportedCredentialId));
        when(config.getProofTypesSupported()).thenReturn(null);
        List<String> proofs = List.of("Proof1", "Proof2");

        CredentialRequestClass credentialRequest = new CredentialRequestClass(
                Map.of(ProofType.JWT.toString(), proofs),
                null,
                supportedCredentialId);

        List<ProofJwt> result = holderBindingService.getValidateHolderPublicKeys(credentialRequest, offer);
        assertTrue(result.isEmpty());
    }

    @Test
    void throwsIfNoProofsProvided() {
        SupportedProofType proofType = new SupportedProofType();
        proofType.setSupportedSigningAlgorithms(List.of("ES256"));
        Map<String, SupportedProofType> proofTypesSupported = Map.of("jwt", proofType);
        when(offer.getMetadataCredentialSupportedId()).thenReturn(List.of(supportedCredentialId));
        when(config.getProofTypesSupported()).thenReturn(proofTypesSupported);

        CredentialRequestClass credentialRequest = new CredentialRequestClass(
                Map.of(ProofType.JWT.toString(), List.of()),
                null,
                supportedCredentialId);

        var e = assertThrows(Oid4vcException.class, () ->
                holderBindingService.getValidateHolderPublicKeys(credentialRequest, offer));

        assertEquals("Proof must be provided for the requested credential", e.getMessage());
    }

    @Test
    void throwsIfMultipleProofsAndNoBatchIssuance() {
        when(offer.getMetadataCredentialSupportedId()).thenReturn(List.of(supportedCredentialId));
        when(config.getProofTypesSupported()).thenReturn(Map.of("type", mock(SupportedProofType.class)));
        when(issuerMetadata.getBatchCredentialIssuance()).thenReturn(null);

        List<String> proofs = List.of("Proof1", "Proof2");

        CredentialRequestClass credentialRequest = new CredentialRequestClass(
                Map.of(ProofType.JWT.toString(), proofs),
                null,
                supportedCredentialId);

        var e = assertThrows(Oid4vcException.class, () ->
                holderBindingService.getValidateHolderPublicKeys(credentialRequest, offer));
        assertEquals("Multiple proofs are not allowed for this credential request", e.getMessage());
    }

    @Test
    void validateHolderPublicKeys_reusedProof_throwsOID4VCIException() {
        when(offer.getMetadataCredentialSupportedId()).thenReturn(List.of("this-is-a-supported-credential-id"));
        when(config.getProofTypesSupported()).thenReturn(Map.of("type", mock(SupportedProofType.class)));
        mockBatchCredentialIssuance(2);

        List<String> proofs = List.of("Proof1", "Proof1");
        var proofJwt = mock(ProofJwt.class);
        when(proofJwt.getProofType()).thenReturn(ProofType.JWT);
        when(proofJwt.isValidHolderBinding(anyString(), anyList(), anyLong())).thenReturn(true);
        when(proofJwt.getBinding()).thenReturn("binding");

        holderBindingService = spy(holderBindingService);


        CredentialRequestClass credentialRequestSpy = spy(new CredentialRequestClass(
                Map.of(ProofType.JWT.toString(), proofs),
                null,
                supportedCredentialId));
        when(credentialRequestSpy.getProofs(anyInt(), anyInt(), any())).thenReturn(List.of(proofJwt, proofJwt));

        var e = assertThrows(Oid4vcException.class, () ->
                holderBindingService.getValidateHolderPublicKeys(credentialRequestSpy, offer));
        assertEquals("Provided proof is not supported for the credential requested.", e.getMessage());
    }

    @Test
    void validateHolderPublicKeys_invalidProof_throwsOID4VCIException() {
        when(offer.getMetadataCredentialSupportedId()).thenReturn(List.of("this-is-a-supported-credential-id"));
        when(config.getProofTypesSupported()).thenReturn(Map.of("type", mock(SupportedProofType.class)));

        List<String> proofs = List.of("Proof1", "Proof2");

        var credentialRequest = new CredentialRequestClass(
                Map.of("bad_proof_type", proofs),
                null,
                supportedCredentialId);

        var exc = assertThrows(Oid4vcException.class, () ->
                spy(holderBindingService).getValidateHolderPublicKeys(spy(credentialRequest), offer));
        assertEquals("Invalid proof", exc.getMessage());
    }

    @Test
    void validateHolderPublicKeys_proofNotSupported_throwsOID4VCIException() {
        when(offer.getMetadataCredentialSupportedId()).thenReturn(List.of("this-is-a-supported-credential-id"));
        when(config.getProofTypesSupported()).thenReturn(Map.of("type", mock(SupportedProofType.class)));

        List<String> proofs = List.of("bad_proof");

        var credentialRequest = new CredentialRequestClass(
                Map.of(ProofType.JWT.toString(), proofs),
                null,
                supportedCredentialId);

        var exc = assertThrows(Oid4vcException.class, () ->
                spy(holderBindingService).getValidateHolderPublicKeys(spy(credentialRequest), offer));
        assertEquals("Provided proof is not supported for the credential requested.", exc.getMessage());
    }

    @Test
    void throwsIfProofsExceedBatchSize() {
        when(offer.getMetadataCredentialSupportedId()).thenReturn(List.of("this-is-a-supported-credential-id"));
        when(config.getProofTypesSupported()).thenReturn(Map.of("type", mock(SupportedProofType.class)));
        mockBatchCredentialIssuance(1);

        List<String> proofs = List.of("Proof1", "Proof2");

        CredentialRequestClass credentialRequest = new CredentialRequestClass(
                Map.of(ProofType.JWT.toString(), proofs),
                null,
                supportedCredentialId);

        var e = assertThrows(Oid4vcException.class, () ->
                holderBindingService.getValidateHolderPublicKeys(credentialRequest, offer));
        assertEquals("The number of proofs must be at least the same as the batch size", e.getMessage());
    }

    @Test
    void givenCorrectParams_whenGetValidateHolderPublicKeys_thenSuccess() {
        CredentialOffer offer = mock(CredentialOffer.class);
        CredentialManagement mgmt = mock(CredentialManagement.class);
        when(offer.getMetadataCredentialSupportedId()).thenReturn(List.of("this-is-a-supported-credential-id"));
        when(offer.getCredentialManagement()).thenReturn(mgmt);
        when(mgmt.getAccessTokenExpirationTimestamp()).thenReturn(Instant.now().plusSeconds(600).getEpochSecond());
        CredentialConfiguration config = mock(CredentialConfiguration.class);
        SupportedProofType proofType = new SupportedProofType();
        proofType.setSupportedSigningAlgorithms(List.of("ES256"));
        when(issuerMetadata.getCredentialConfigurationById(any())).thenReturn(config);
        when(config.getProofTypesSupported()).thenReturn(Map.of("jwt", proofType));
        mockBatchCredentialIssuance(3);

        List<String> proofs = holderKeys.stream().map(holderKey -> assertDoesNotThrow(() -> TestServiceUtils.createHolderProof(holderKey,
                "did:example:issuer", new SelfContainedNonce(nonceService.getNonceSecret()).getNonce(),
                ProofType.JWT.getClaimTyp()))).toList();

        CredentialRequestClass credentialRequest = new CredentialRequestClass(
                Map.of(ProofType.JWT.toString(), proofs),
                null,
                supportedCredentialId);

        assertDoesNotThrow(() -> holderBindingService.getValidateHolderPublicKeys(credentialRequest, offer));
    }

    @Test
    void throwsInvalidNonceException_whenNonceIsReused() {
        // arrange: supported proof type
        SupportedProofType proofType = new SupportedProofType();
        proofType.setSupportedSigningAlgorithms(List.of("ES256"));
        when(offer.getMetadataCredentialSupportedId()).thenReturn(List.of(supportedCredentialId));
        when(config.getProofTypesSupported()).thenReturn(Map.of("jwt", proofType));

        // mock a proof JWT with a reusable nonce
        ProofJwt proofJwt = mock(ProofJwt.class);
        when(proofJwt.getProofType()).thenReturn(ProofType.JWT);
        when(proofJwt.isValidHolderBinding(anyString(), anyList(), anyLong()))
            .thenReturn(true);
        when(proofJwt.getBinding()).thenReturn("binding-1");

        // create a nonce that will be reported as already used
        SelfContainedNonce reusedNonce = new SelfContainedNonce(nonceService.getNonceSecret());
        when(proofJwt.getNonce()).thenReturn(reusedNonce);
        when(nonceService.isUsedNonce(reusedNonce)).thenReturn(true);

        // spy the request class to return our mocked proof list
        CredentialRequestClass credentialRequest = mock(CredentialRequestClass.class);
        when(credentialRequest.getProofs(anyInt(), anyInt(), any()))
            .thenReturn(List.of(proofJwt));

        // act & assert
        Oid4vcException ex = assertThrows(Oid4vcException.class,
                () -> holderBindingService.getValidateHolderPublicKeys(credentialRequest, offer));

        // the service should wrap the InvalidNonceException as INVALID_NONCE
        assertThat(ex.getError())
            .as("When an invalid or reused nonce is used in a proof a invalid_nonce error must be thrown")
            .isEqualTo(INVALID_NONCE);
    }

    @Test
    void getValidateHolderPublicKeys_nonceUsedConcurrently_throwsInvalidNonce() {
        var credentialRequest = mockSingleProofRequestWithUnusedNonce();
        // another request registered the same nonce after the reuse check
        when(nonceService.invalidateSelfContainedNonce(anyList())).thenReturn(false);

        Oid4vcException ex = assertThrows(Oid4vcException.class,
                () -> holderBindingService.getValidateHolderPublicKeys(credentialRequest, offer));

        assertThat(ex.getError()).isEqualTo(INVALID_NONCE);
    }

    @Test
    void getHolderPublicKey_nonceUsedConcurrently_throwsInvalidNonce() {
        var credentialRequest = mockSingleProofRequestWithUnusedNonce();
        // another request registered the same nonce after the reuse check
        when(nonceService.registerNonce(any())).thenReturn(false);

        Oid4vcException ex = assertThrows(Oid4vcException.class,
                () -> holderBindingService.getHolderPublicKey(credentialRequest, offer));

        assertThat(ex.getError()).isEqualTo(INVALID_NONCE);
    }

    private CredentialRequestClass mockSingleProofRequestWithUnusedNonce() {
        SupportedProofType proofType = new SupportedProofType();
        proofType.setSupportedSigningAlgorithms(List.of("ES256"));
        when(offer.getMetadataCredentialSupportedId()).thenReturn(List.of(supportedCredentialId));
        when(config.getProofTypesSupported()).thenReturn(Map.of("jwt", proofType));

        ProofJwt proofJwt = mock(ProofJwt.class);
        when(proofJwt.getProofType()).thenReturn(ProofType.JWT);
        when(proofJwt.isValidHolderBinding(anyString(), anyList(), anyLong())).thenReturn(true);
        when(proofJwt.getBinding()).thenReturn("binding-1");

        SelfContainedNonce nonce = new SelfContainedNonce(nonceService.getNonceSecret());
        when(proofJwt.getNonce()).thenReturn(nonce);
        when(nonceService.isUsedNonce(nonce)).thenReturn(false);

        CredentialRequestClass credentialRequest = mock(CredentialRequestClass.class);
        when(credentialRequest.getProofs(anyInt(), anyInt(), any())).thenReturn(List.of(proofJwt));
        return credentialRequest;
    }

    private void mockBatchCredentialIssuance(int batchSize) {
        var batchCredentialIssuance = new BatchCredentialIssuance(batchSize);
        when(issuerMetadata.getBatchCredentialIssuance()).thenReturn(batchCredentialIssuance);
    }


}