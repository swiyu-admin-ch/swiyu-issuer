package ch.admin.bj.swiyu.issuer.service;

import ch.admin.bj.swiyu.issuer.domain.credentialoffer.CredentialOffer;
import ch.admin.bj.swiyu.issuer.service.persistence.CredentialPersistenceService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.util.UUID;

/**
 * Service responsible for expiring credential offers.
 *
 * <p>{@link #expireOffer(UUID)} runs in its own transaction and is used by the expiration scheduler.
 * {@link #expireCredentialOfferIfExpired(CredentialOffer)} joins the caller's transaction and is used when an offer
 * has already been loaded by the request/management flow.</p>
 */
@Service
@Slf4j
@RequiredArgsConstructor
public class CredentialOfferExpirationService {

    private final CredentialPersistenceService persistenceService;
    private final CredentialStateService stateService;

    /**
     * Expires the offer by ID if it has an unprocessed expiration in a new transaction.
     *
     * @param offerId the UUID of the offer
     * @return {@code true} if the offer was expired, {@code false} if it was skipped because it is no longer expired
     * @throws ch.admin.bj.swiyu.issuer.common.exception.ResourceNotFoundException if no offer with the given ID exists
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public boolean expireOffer(UUID offerId) {
        var offer = persistenceService.findCredentialOfferByIdForUpdate(offerId);

        if (!offer.hasUnprocessedExpiration()) {
            log.debug("Skipping credential offer {} in status {} with expiration timestamp {}: no longer expired",
                    offerId, offer.getCredentialStatus(), offer.getOfferExpirationTimestamp());
            return false;
        }

        stateService.expireOfferAndPublish(offer);
        return true;
    }

    /**
     * Expires the offer within the caller's transaction if it has an unprocessed expiration.
     *
     * @param offer the offer to check and potentially expire
     * @return the same offer instance, marked as expired if applicable
     */
    @Transactional(propagation = Propagation.REQUIRED)
    public CredentialOffer expireCredentialOfferIfExpired(CredentialOffer offer) {
        if (offer.hasUnprocessedExpiration()) {
            stateService.expireOfferAndPublish(offer);
        }
        return offer;
    }
}
