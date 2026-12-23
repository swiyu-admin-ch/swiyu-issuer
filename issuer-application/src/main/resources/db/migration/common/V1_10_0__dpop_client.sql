-- Creates a UNLOGGED (faster, but less crash resistant) table to act as a cache
CREATE UNLOGGED TABLE dpop_cache
(
    key            text      not null,
    issued_at      TIMESTAMP,
    jwk_thumbprint text,
    expires_at     TIMESTAMP NOT NULL
);

ALTER TABLE dpop_cache
    ADD CONSTRAINT dpop_cache_pkey PRIMARY KEY (key);

CREATE INDEX idx_dpop_cache_expires_at ON dpop_cache (expires_at);