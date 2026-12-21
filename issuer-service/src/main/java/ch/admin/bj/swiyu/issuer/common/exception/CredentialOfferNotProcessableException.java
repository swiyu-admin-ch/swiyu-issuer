package ch.admin.bj.swiyu.issuer.common.exception;

import java.util.Map;

/**
 * Signals that a credential offer cannot be processed because it is no longer in a processable state.
 *
 * <p>This type allows the deferred issuance flow to distinguish this expected rejection from other
 * {@link Oid4vcException}s. The expiration transition that produced the terminal state may therefore be
 * committed even though the request itself is rejected.</p>
 */
public class CredentialOfferNotProcessableException extends Oid4vcException {

    /**
     * Creates an exception for a credential offer that is no longer processable.
     *
     * @param message the detail message
     * @param context additional context such as the offer, transaction and current status
     */
    public CredentialOfferNotProcessableException(String message, Map<String, Object> context) {
        super(CredentialRequestError.CREDENTIAL_REQUEST_DENIED, message, context);
    }
}
