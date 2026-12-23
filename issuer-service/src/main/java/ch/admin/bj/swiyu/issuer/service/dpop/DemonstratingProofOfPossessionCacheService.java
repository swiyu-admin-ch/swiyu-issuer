package ch.admin.bj.swiyu.issuer.service.dpop;

import ch.admin.bj.swiyu.issuer.domain.oauth.DPoPCacheEntryRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.concurrent.TimeUnit;

/**
 * This service is for acting in spring-security OAuth 2.0 DPoP cache, to replace the default in-memory cache
 */
@Service
@RequiredArgsConstructor
public class DemonstratingProofOfPossessionCacheService {

    private final DPoPCacheEntryRepository repository;

    @Transactional
    @Scheduled(
            fixedDelayString = "${application.dpop-cache-cleanup-interval-seconds:30}",
            timeUnit = TimeUnit.SECONDS)
    public void cleanExpiredEntries() {
        repository.deleteAllOlderThan(Instant.now());
    }

}
