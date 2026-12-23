package ch.admin.bj.swiyu.issuer.domain.oauth;

import lombok.RequiredArgsConstructor;
import org.jspecify.annotations.Nullable;
import org.springframework.cache.Cache;
import org.springframework.cache.support.SimpleValueWrapper;
import org.springframework.security.oauth2.jwt.DPoPProofReplayValidator;

import java.util.concurrent.Callable;

@RequiredArgsConstructor
public class DPoPCache implements Cache {

    public static final String NAME = "DPoPCache";

    private final DPoPCacheEntryRepository repository;

    private static DPoPProofReplayValidator.CacheValue toCacheValue(DPoPCacheEntry entry) {
        return new DPoPProofReplayValidator.CacheValue(
                entry.getIssuedAt(),
                entry.getExpiresAt(),
                entry.getJwkThumbprint());
    }

    private static String requireStringKey(Object key) {
        if (key instanceof String stringKey) {
            return stringKey;
        }
        throw new IllegalArgumentException("DPoP cache key must be a String");
    }

    private static DPoPProofReplayValidator.CacheValue requireCacheValue(@Nullable Object value) {
        if (value instanceof DPoPProofReplayValidator.CacheValue cacheValue) {
            return cacheValue;
        }
        throw new IllegalArgumentException(
                "DPoP cache value must be a DPoPProofReplayValidator.CacheValue");
    }

    @Override
    public String getName() {
        return NAME;
    }

    @Override
    public Object getNativeCache() {
        return repository;
    }

    @Override
    public @Nullable ValueWrapper get(Object key) {
        return repository.findById(requireStringKey(key))
                .<ValueWrapper>map(entry -> new SimpleValueWrapper(toCacheValue(entry)))
                .orElse(null);
    }

    @Override
    public @Nullable <T> T get(Object key, @Nullable Class<T> type) {
        ValueWrapper wrapper = get(key);
        if (wrapper == null) {
            return null;
        }

        Object value = wrapper.get();
        if (type != null && !type.isInstance(value)) {
            throw new IllegalStateException(
                    "Cached value is not of required type [" + type.getName() + "]: " + value);
        }

        @SuppressWarnings("unchecked")
        T result = (T) value;
        return result;
    }

    @Override
    public @Nullable <T> T get(Object key, Callable<T> valueLoader) {
        throw new UnsupportedOperationException();
    }

    @Override
    public void put(Object key, @Nullable Object value) {
        var cacheValue = requireCacheValue(value);
        repository.upsert(
                requireStringKey(key),
                cacheValue.getJwkThumbprint(),
                cacheValue.getIssuedAt(),
                cacheValue.getExpiresAt());
    }

    @Override
    public @Nullable ValueWrapper putIfAbsent(Object key, @Nullable Object value) {
        String cacheKey = requireStringKey(key);
        DPoPProofReplayValidator.CacheValue cacheValue = requireCacheValue(value);

        int inserted = repository.insertIfAbsent(
                cacheKey,
                cacheValue.getJwkThumbprint(),
                cacheValue.getIssuedAt(),
                cacheValue.getExpiresAt());

        if (inserted == 1) {
            return null;
        }

        // Returning any non-null wrapper is sufficient for the validator.
        // Prefer the stored value, with the candidate as a fail-safe fallback.
        return repository.findById(cacheKey)
                .<ValueWrapper>map(entry -> new SimpleValueWrapper(toCacheValue(entry)))
                .orElseGet(() -> new SimpleValueWrapper(cacheValue));
    }

    @Override
    public void evict(Object key) {
        repository.deleteByCacheKey(requireStringKey(key));
    }

    @Override
    public void clear() {
        repository.deleteAllEntries();
    }
}
