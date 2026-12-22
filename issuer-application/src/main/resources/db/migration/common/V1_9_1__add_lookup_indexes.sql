-- EMC: Expand
-- Add indexes for the columns used to look up offers and management entries.
-- Without them every token, refresh token, pre-authorized code or tenant lookup is a
-- sequential scan, so request latency grows with the table size.
-- IF NOT EXISTS keeps the migration safe for installations that already created
-- these indexes manually.
-- Note: CREATE INDEX blocks writes on the table while it runs. On large tables, time the
-- migration on a copy of the production data first.
CREATE INDEX IF NOT EXISTS idx_credential_offer_pre_authorized_code
    ON credential_offer (pre_authorized_code);

CREATE INDEX IF NOT EXISTS idx_credential_offer_credential_management_id
    ON credential_offer (credential_management_id);

CREATE INDEX IF NOT EXISTS idx_credential_management_access_token
    ON credential_management (access_token);

CREATE INDEX IF NOT EXISTS idx_credential_management_refresh_token
    ON credential_management (refresh_token);

CREATE INDEX IF NOT EXISTS idx_credential_management_metadata_tenant_id
    ON credential_management (metadata_tenant_id);
