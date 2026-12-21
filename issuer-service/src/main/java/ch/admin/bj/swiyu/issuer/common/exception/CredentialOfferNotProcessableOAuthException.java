package ch.admin.bj.swiyu.issuer.common.exception;

/**
 * Signals that a credential offer cannot be used for an OAuth token request because it is no longer in the
 * {@code OFFERED} state.
 *
 * <p>This type allows the token flow to distinguish this expected rejection from other OAuth failures. The
 * expiration transition that may have been applied while loading the offer can therefore be committed without
 * committing unrelated partial changes.</p>
 */
public class CredentialOfferNotProcessableOAuthException extends OAuthException {

    /**
     * Creates an exception for a credential offer that can no longer be used to obtain a token.
     *
     * @param message the detail message
     */
    public CredentialOfferNotProcessableOAuthException(String message) {
        super(OAuthError.INVALID_GRANT, message);
    }
}
