package ch.admin.bj.swiyu.issuer;

import ch.admin.bj.swiyu.issuer.common.exception.*;
import ch.admin.bj.swiyu.issuer.dto.exception.ApiErrorDto;
import ch.admin.bj.swiyu.issuer.dto.oid4vci.CredentialRequestErrorDto;
import ch.admin.bj.swiyu.issuer.dto.oid4vci.OAuthErrorDto;
import ch.admin.bj.swiyu.issuer.infrastructure.web.DefaultExceptionHandler;
import ch.admin.bj.swiyu.issuer.service.NonceService;
import jakarta.validation.ConstraintViolationException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.context.request.WebRequest;

import java.util.Set;

import static org.assertj.core.api.AssertionsForClassTypes.assertThat;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

@ExtendWith({OutputCaptureExtension.class, MockitoExtension.class})
class DefaultExceptionHandlerTest {

    private DefaultExceptionHandler handler;

    @Mock
    private NonceService nonceService;


    @BeforeEach
    void setUp() {
        handler = new DefaultExceptionHandler(nonceService);
    }

    @ParameterizedTest
    @EnumSource(OAuthErrorDto.class)
    void handleOAuthExceptions_shouldReturnCodeAndType(OAuthErrorDto errorEnum) {
        var errorMessage = "Oauth error message";
        OAuthError error = OAuthError.valueOf(errorEnum.name());
        OAuthException ex = new OAuthException(error, errorMessage);

        ResponseEntity<ApiErrorDto> response = handler.handleOAuthException(ex);
        var body = response.getBody();

        // Then
        assertEquals(errorEnum.getHttpStatus(), response.getStatusCode());
        assertNotNull(body);
        assertEquals(errorMessage, body.getErrorDescription());
    }

    @ParameterizedTest
    @EnumSource(CredentialRequestErrorDto.class)
    void handleOAuthExceptions_shouldReturnCodeAndType(CredentialRequestErrorDto errorEnum) {
        var errorMessage = "Oauth error message";
        CredentialRequestError error = CredentialRequestError.valueOf(errorEnum.name());
        Oid4vcException ex = new Oid4vcException(error, errorMessage);

        ResponseEntity<ApiErrorDto> response = handler.handleOID4VCException(ex);
        var body = response.getBody();

        // Then
        assertEquals(HttpStatus.BAD_REQUEST, response.getStatusCode());
        assertNotNull(body);
        assertEquals(errorMessage, body.getErrorDescription());
    }

    @ParameterizedTest
    @ValueSource(strings = {"application/json", "application/jwt", "application/jwt, application/json", "*/*"})
    void handleResourceNotFoundException_shouldReturnNotFound(String acceptHeader) {
        var errorMessage = "Resource not found";
        var exception = new ResourceNotFoundException("Resource not found");
        ResponseEntity<Object> response = handler.handleResourceNotFoundException(exception, mockWebRequest(acceptHeader));
        validateErrorResponse(acceptHeader, response, HttpStatus.NOT_FOUND, errorMessage);
    }

    @ParameterizedTest
    @ValueSource(strings = {"application/json", "application/jwt", "application/jwt, application/json", "*/*"})
    void handleResourceGoneException_shouldReturnGone(String acceptHeader) {
        var errorMessage = "Resource is gone";
        var exception = new ResourceGoneException(errorMessage);
        ResponseEntity<Object> response = handler.handleResourceGoneException(exception, mockWebRequest(acceptHeader));
        validateErrorResponse(acceptHeader, response, HttpStatus.GONE, errorMessage);
    }

    @ParameterizedTest
    @ValueSource(strings = {"application/json", "application/jwt", "application/jwt, application/json", "*/*"})
    void handleBadRequestException_shouldReturnBadRequest(String acceptHeader) {
        var errorMessage = "Bad Request error message";
        var exception = new BadRequestException(errorMessage);
        ResponseEntity<Object> response = handler.handleBadRequestException(exception, mockWebRequest(acceptHeader));
        validateErrorResponse(acceptHeader, response, HttpStatus.BAD_REQUEST, errorMessage);

    }

    @Test
    void handleStatusListException_shouldReturnInternalServerError(CapturedOutput output) {
        var errorMessage = "Create StatusList error message";
        var exception = new CreateStatusListException(errorMessage);
        ResponseEntity<ApiErrorDto> response = handler.handleStatusListException(exception);
        var body = response.getBody();

        assertEquals(HttpStatus.INTERNAL_SERVER_ERROR, response.getStatusCode());
        assertNotNull(body);
        assertEquals(errorMessage, body.getErrorDetails());

        // test if error is logged
        assertThat(output.getAll()).contains(errorMessage);
    }

    @Test
    void handleStatusListExceptionWithCause_shouldReturnInternalServerError(CapturedOutput output) {
        HttpClientErrorException statusListException = new HttpClientErrorException(HttpStatus.NOT_FOUND, "Not found");
        var errorMessage = "Create StatusList error message";
        var expectedErrorMessage = "Create StatusList error message - caused by - %s".formatted(statusListException.getMessage());
        var exception = new CreateStatusListException(errorMessage, statusListException);
        ResponseEntity<ApiErrorDto> response = handler.handleStatusListException(exception);
        var body = response.getBody();

        assertEquals(HttpStatus.INTERNAL_SERVER_ERROR, response.getStatusCode());
        assertNotNull(body);

        // test if error is logged
        assertThat(output.getAll()).contains("Status List Exception intercepted");
        assertEquals(expectedErrorMessage, body.getErrorDetails());
    }

    @Test
    void handleUpdateStatusListException_shouldReturnInternalServerError() {
        var errorMessage = "Update StatusList error message";
        var exception = new UpdateStatusListException(errorMessage);
        ResponseEntity<ApiErrorDto> response = handler.handleStatusListException(exception);
        var body = response.getBody();

        assertEquals(HttpStatus.INTERNAL_SERVER_ERROR, response.getStatusCode());
        assertNotNull(body);
        assertEquals(errorMessage, body.getErrorDetails());
    }

    @ParameterizedTest
    @ValueSource(strings = {"application/json", "application/jwt", "application/jwt, application/json", "*/*"})
    void handleConfigurationException_shouldReturnInternalServerError(String acceptHeader, CapturedOutput output) {
        var errorMessage = "Configuration error message";
        var exception = new ConfigurationException(errorMessage);
        ResponseEntity<Object> response = handler.handleConfigurationException(exception, mockWebRequest(acceptHeader));
        validateErrorResponse(acceptHeader, response, HttpStatus.INTERNAL_SERVER_ERROR, errorMessage);


        // test if error is logged
        assertThat(output.getAll()).contains("Configuration Exception intercepted");
    }

    @ParameterizedTest
    @ValueSource(strings = {"application/json", "application/jwt", "application/jwt, application/json", "*/*"})
    void handleDefaultException_shouldReturnInternalServerError(String acceptHeader) {
        var errorMessage = "Default error message";
        var exception = new Exception(errorMessage);
        ResponseEntity<Object> response = handler.handle(exception, mockWebRequest(acceptHeader));
        // We do not want to share internal errors -> No message
        validateErrorResponse(acceptHeader, response, HttpStatus.INTERNAL_SERVER_ERROR, null);

    }

    @ParameterizedTest
    @ValueSource(strings = {"application/json", "application/jwt", "application/jwt, application/json", "*/*"})
    void handleCredentialException_shouldReturnBadRequest(String acceptHeader) {
        final String errorMessage = "Credential error message";
        final CredentialException exception = new CredentialException(errorMessage);
        final ResponseEntity<Object> response = handler.handleBadRequestException(exception, mockWebRequest(acceptHeader));
        validateErrorResponse(acceptHeader, response, HttpStatus.BAD_REQUEST, errorMessage);

    }

    @Test
    void handleRenewalException_withHTTPStatusCodeBAD_REQUEST_shouldReturnBadRequestWithCorrectCode() {
        var errorMessage = "Credential error message";
        var exception = new RenewalException(HttpStatus.BAD_REQUEST, errorMessage);
        final ResponseEntity<ApiErrorDto> response = handler.handleRenewalException(exception);
        final ApiErrorDto body = response.getBody();

        assertEquals(HttpStatus.BAD_REQUEST, response.getStatusCode());
        assertNotNull(body);
        assertEquals("credential_request_denied", body.getErrorCode());
        assertEquals(errorMessage, body.getErrorDescription());
    }

    @ParameterizedTest
    @ValueSource(strings = {"application/json", "application/jwt", "application/jwt, application/json", "*/*"})
    void handleConstraintViolationException_shouldReturnUnprocessableEntity(String acceptHeader) {
        final ConstraintViolationException exception = new ConstraintViolationException("invalid field value", Set.of());
        final ResponseEntity<Object> response = handler.handleConstraintViolationException(exception, mockWebRequest(acceptHeader));

        assertEquals(HttpStatus.UNPROCESSABLE_CONTENT, response.getStatusCode());

        if (acceptHeader.contains("json") || acceptHeader.contains("/*")) {
            assertNotNull(response.getBody());
            assertThat(response.getBody()).isInstanceOf(ApiErrorDto.class);

            final ApiErrorDto body = (ApiErrorDto) response.getBody();
            assertEquals("Unprocessable Content", body.getErrorDescription());
            assertEquals("invalid field value", body.getErrorDetails());
        } else {
            assertEquals("Unprocessable Content", response.getBody());
        }
    }

    private WebRequest mockWebRequest(String acceptHeader) {
        var mockRequest = mock(WebRequest.class);
        when(mockRequest.getHeader("Accept")).thenReturn(acceptHeader);
        return mockRequest;
    }

    private void validateErrorResponse(String acceptHeader, ResponseEntity<Object> response, HttpStatus status, String errorMessage) {
        assertEquals(status, response.getStatusCode());
        if (acceptHeader.contains("json") || acceptHeader.contains("/*")) {
            var body = (ApiErrorDto) response.getBody();
            assertNotNull(body);
            assertEquals(errorMessage, body.getErrorDetails());
        } else {
            assertEquals(status.getReasonPhrase(), response.getBody());
        }
    }

}