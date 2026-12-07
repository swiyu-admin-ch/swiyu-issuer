package ch.admin.bj.swiyu.issuer.infrastructure.web;

import ch.admin.bj.swiyu.issuer.common.exception.BadRequestException;
import ch.admin.bj.swiyu.issuer.common.exception.ConfigurationException;
import ch.admin.bj.swiyu.issuer.common.exception.CreateStatusListException;
import ch.admin.bj.swiyu.issuer.common.exception.CredentialException;
import ch.admin.bj.swiyu.issuer.common.exception.DemonstratingProofOfPossessionError;
import ch.admin.bj.swiyu.issuer.common.exception.DemonstratingProofOfPossessionException;
import ch.admin.bj.swiyu.issuer.common.exception.InvalidTxCodeException;
import ch.admin.bj.swiyu.issuer.common.exception.OAuthException;
import ch.admin.bj.swiyu.issuer.common.exception.Oid4vcException;
import ch.admin.bj.swiyu.issuer.common.exception.RenewalException;
import ch.admin.bj.swiyu.issuer.common.exception.ResourceGoneException;
import ch.admin.bj.swiyu.issuer.common.exception.ResourceNotFoundException;
import ch.admin.bj.swiyu.issuer.common.exception.SignedMetadataUnsupportedException;
import ch.admin.bj.swiyu.issuer.common.exception.UpdateStatusListException;
import ch.admin.bj.swiyu.issuer.dto.exception.ApiErrorDto;
import ch.admin.bj.swiyu.issuer.dto.exception.DpopErrorDto;
import ch.admin.bj.swiyu.issuer.service.NonceService;
import jakarta.validation.ConstraintViolationException;
import lombok.NonNull;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import org.jetbrains.annotations.NotNull;
import org.springframework.dao.PessimisticLockingFailureException;
import org.springframework.http.*;
import org.springframework.web.ErrorResponse;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.context.request.WebRequest;
import org.springframework.web.server.NotAcceptableStatusException;
import org.springframework.web.servlet.mvc.method.annotation.ResponseEntityExceptionHandler;

import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static ch.admin.bj.swiyu.issuer.dto.oid4vci.CredentialRequestErrorDto.CREDENTIAL_REQUEST_DENIED;
import static ch.admin.bj.swiyu.issuer.infrastructure.web.CredentialMapper.oauthErrorToApiErrorDto;
import static ch.admin.bj.swiyu.issuer.infrastructure.web.CredentialMapper.toCredentialRequestErrorResponseDto;
import static org.springframework.http.HttpStatus.*;

@RestControllerAdvice
@Slf4j
@RequiredArgsConstructor
public class DefaultExceptionHandler extends ResponseEntityExceptionHandler {

    private final NonceService nonceService;

    @ExceptionHandler({OAuthException.class, InvalidTxCodeException.class})
    public ResponseEntity<ApiErrorDto> handleOAuthException(final OAuthException exception) {
        ApiErrorDto apiError = oauthErrorToApiErrorDto(exception);
        log.debug("OAuthException: {}", exception.getMessage());
        return new ResponseEntity<>(apiError, apiError.getStatus());
    }

    @ExceptionHandler(RenewalException.class)
    public ResponseEntity<ApiErrorDto> handleRenewalException(final RenewalException exception) {
        ApiErrorDto apiError = ApiErrorDto.builder()
                .errorCode(CREDENTIAL_REQUEST_DENIED.getErrorCode())
                .errorDescription(exception.getMessage())
                .status(exception.getHttpStatus())
                .build();
        log.debug("Renewal exception: {}", exception.getMessage());
        return new ResponseEntity<>(apiError, apiError.getStatus());
    }


    @ExceptionHandler(Oid4vcException.class)
    public ResponseEntity<ApiErrorDto> handleOID4VCException(final Oid4vcException exception) {
        if (exception.getContext() == null || exception.getContext().isEmpty()) {
            log.info("Oid4vcException: {}", exception.getMessage());
        } else {
            log.info("Oid4vcException: {}, context={}", exception.getMessage(), exception.getContext());
        }
        var apiError = toCredentialRequestErrorResponseDto(exception);

        return new ResponseEntity<>(apiError, apiError.getStatus());
    }

    @ExceptionHandler(ResourceNotFoundException.class)
    public ResponseEntity<Object> handleResourceNotFoundException(final ResourceNotFoundException exception, WebRequest request) {
        log.debug("Resource not found", exception);
        final ApiErrorDto apiErrorV2 = ApiErrorDto.builder()
                .errorDescription(NOT_FOUND.getReasonPhrase())
                .errorDetails(exception.getMessage())
                .status(NOT_FOUND)
                .build();
        return createResponseEntity(apiErrorV2, request);
    }

    /**
     * Handles a resource that existed but is no longer available when an offer is in a terminal state.
     *
     * @param exception the exception describing the gone resource
     * @return a {@code 410 GONE} response describing the resource
     */
    @ExceptionHandler(ResourceGoneException.class)
    public ResponseEntity<Object> handleResourceGoneException(final ResourceGoneException exception, WebRequest request) {
        final ApiErrorDto apiError = ApiErrorDto.builder()
                .errorDescription(GONE.getReasonPhrase())
                .errorDetails(exception.getMessage())
                .status(GONE)
                .build();
        log.debug("Resource gone", exception);
        return createResponseEntity(apiError, request);
    }

    @ExceptionHandler({BadRequestException.class, IllegalStateException.class})
    public ResponseEntity<Object> handleBadRequestException(final Exception exception, WebRequest request) {
        final ApiErrorDto apiErrorV2 = ApiErrorDto.builder()
                .errorDescription(BAD_REQUEST.getReasonPhrase())
                .errorDetails(exception.getMessage())
                .status(BAD_REQUEST)
                .build();
        log.debug("Bad Request intercepted", exception);
        return createResponseEntity(apiErrorV2, request);

    }

    /**
     * Handles a failure to acquire a pessimistic database lock in time (e.g. the
     * {@code CredentialManagement} row lock used to serialize revocation against a
     * concurrently running renewal, see EIDOMNI-1216).
     *
     * <p>Returns {@code 409 CONFLICT} instead of falling through to the generic
     * {@link #handle(Exception)} handler, so operators can distinguish a transient
     * lock contention (safe to retry) from an unexpected server error.</p>
     *
     * @param exception the lock acquisition failure
     * @return a {@code 409 CONFLICT} response describing the conflict
     */
    @ExceptionHandler(PessimisticLockingFailureException.class)
    public ResponseEntity<Object> handlePessimisticLockingFailureException(final PessimisticLockingFailureException exception, WebRequest request) {
        final ApiErrorDto apiError = ApiErrorDto.builder()
                .errorDescription(CONFLICT.getReasonPhrase())
                .errorDetails("The requested credential is currently locked by another operation. Please retry.")
                .status(CONFLICT)
                .build();
        log.warn("Pessimistic lock could not be acquired in time: {}", exception.getMessage());
        return createResponseEntity(apiError, request);
    }

    @ExceptionHandler({CreateStatusListException.class, UpdateStatusListException.class})
    public ResponseEntity<ApiErrorDto> handleStatusListException(final Exception exception) {
        var exceptionMessage = exception.getMessage();
        if (exception.getCause() != null) {
            exceptionMessage += " - caused by - " + exception.getCause().getMessage();
        }

        final ApiErrorDto apiErrorV2 = ApiErrorDto.builder()
                .errorDescription(INTERNAL_SERVER_ERROR.getReasonPhrase())
                .errorDetails(exceptionMessage)
                .status(INTERNAL_SERVER_ERROR)
                .build();
        log.error("Status List Exception intercepted", exception);
        return new ResponseEntity<>(apiErrorV2, apiErrorV2.getStatus());
    }

    @ExceptionHandler({ConfigurationException.class, CredentialException.class})
    public ResponseEntity<Object> handleConfigurationException(final Exception exception, WebRequest request) {
        log.error("Configuration Exception intercepted", exception);
        final ApiErrorDto apiErrorV2 = ApiErrorDto.builder()
                .errorDescription(INTERNAL_SERVER_ERROR.getReasonPhrase())
                .errorDetails(exception.getMessage())
                .status(INTERNAL_SERVER_ERROR)
                .build();
        return createResponseEntity(apiErrorV2, request);
    }

    @ExceptionHandler(ConstraintViolationException.class)
    public ResponseEntity<Object> handleConstraintViolationException(final Exception exception, WebRequest request) {
        var errors = exception.getMessage();

        return handleUnprocessableEntity(errors, request);
    }

    @ExceptionHandler
    public ResponseEntity<Object> handle(final Exception exception, WebRequest request) {
        final ApiErrorDto apiErrorV2 = ApiErrorDto.builder()
                .errorDescription(INTERNAL_SERVER_ERROR.getReasonPhrase())
                .status(INTERNAL_SERVER_ERROR)
                .build();

        log.error("Unknown Exception occurred", exception);
        return createResponseEntity(apiErrorV2, request);
    }

    @ExceptionHandler
    public ResponseEntity<DpopErrorDto> handleDpopException(final DemonstratingProofOfPossessionException ex) {
        HttpStatus responseStatus = UNAUTHORIZED;
        HttpHeaders responseHeaders = new HttpHeaders();
        if (DemonstratingProofOfPossessionError.USE_DPOP_NONCE.equals(ex.getDpopError())) {
            responseStatus = BAD_REQUEST;
            responseHeaders.put("DPoP-Nonce", List.of(nonceService.createNonce().nonce()));
        } else {
            log.debug("DPoP faulty user input intercepted", ex);
        }
        return new ResponseEntity<>(DpopErrorDto.builder()
                .errorCode(ex.getDpopError().getName())
                .errorDescription(ex.getMessage())
                .build(), responseHeaders, responseStatus);
    }

    @ExceptionHandler
    public ResponseEntity<ErrorResponse> handleSignedMetadataUnsupportedException(final SignedMetadataUnsupportedException ex) {
        ErrorResponse err = new NotAcceptableStatusException(
                "Only supports application/json for the used endpoint");

        return ResponseEntity.status(HttpStatus.NOT_ACCEPTABLE)
                .body(err);
    }


    @NotNull
    @Override
    protected ResponseEntity<Object> handleMethodArgumentNotValid(@NotNull MethodArgumentNotValidException ex,
                                                                  @NonNull HttpHeaders headers,
                                                                  @NonNull HttpStatusCode status,
                                                                  @NonNull WebRequest request) {

        String errors = Stream.concat(
                        ex.getBindingResult().getFieldErrors()
                                .stream().map(error -> String.format("%s: %s", error.getField(), error.getDefaultMessage())),
                        ex.getBindingResult().getGlobalErrors().stream().map(error -> String.format("%s: %s", error.getObjectName(), error.getDefaultMessage()))
                ).sorted()
                .collect(Collectors.joining(", "));

        return handleUnprocessableEntity(errors, request);
    }

    private ResponseEntity<Object> handleUnprocessableEntity(String errors, WebRequest request) {
        log.info("Received bad request. Details: {}", errors);

        final ApiErrorDto apiErrorV2 = ApiErrorDto.builder()
                .errorDescription(UNPROCESSABLE_CONTENT.getReasonPhrase())
                .errorDetails(errors)
                .status(UNPROCESSABLE_CONTENT)
                .build();

        return createResponseEntity(apiErrorV2, request);
    }

    private boolean acceptsJsonResponse(String acceptHeader) {
        if (StringUtils.isEmpty(acceptHeader)) {
            // Receiver does not care and accepts everything
            return true;
        }
        List<MediaType> mediaTypes = MediaType.parseMediaTypes(acceptHeader);
        return mediaTypes.contains(MediaType.APPLICATION_JSON);
    }

    private ResponseEntity<Object> createResponseEntity(ApiErrorDto errorDto, WebRequest request) {
        if (acceptsJsonResponse(request.getHeader("Accept"))) {
            // Error as application/json
            return new ResponseEntity<>(errorDto, errorDto.getStatus());
        }
        // Error as simple string
        return ResponseEntity.status(errorDto.getStatus()).body(errorDto.getErrorDescription());
    }
}
