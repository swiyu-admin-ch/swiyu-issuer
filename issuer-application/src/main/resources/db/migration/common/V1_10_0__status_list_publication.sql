-- EMC: Expand
-- Publication record per status list. A status change increments content_version in the same transaction as the
-- status bits. A successful upload to the status registry stores the uploaded version in published_version, so a list
-- is pending publication while content_version > published_version.
-- lock_owner and locked_until form a lease-based lock that serializes uploads of the same list across all instances
-- without holding a database lock (or connection) during the upload.
-- New table only: previous application versions do not read or write it.
CREATE TABLE status_list_publication
(
    status_list_id    uuid   NOT NULL,
    content_version   bigint NOT NULL DEFAULT 0,
    published_version bigint NOT NULL DEFAULT 0,
    lock_owner        uuid,
    locked_until      timestamp with time zone,
    CONSTRAINT status_list_publication_pkey PRIMARY KEY (status_list_id),
    CONSTRAINT status_list_publication_status_list_fkey FOREIGN KEY (status_list_id)
        REFERENCES status_list (id) ON DELETE CASCADE
);

COMMENT ON TABLE status_list_publication IS 'Tracks which version of a status list has been published to the status registry. Pending while content_version > published_version.';
COMMENT ON COLUMN status_list_publication.content_version IS 'Incremented with every committed change of the status list content.';
COMMENT ON COLUMN status_list_publication.published_version IS 'Highest content_version that has been uploaded to the status registry.';
COMMENT ON COLUMN status_list_publication.lock_owner IS 'Random token of the upload currently holding the publication lock, if any.';
COMMENT ON COLUMN status_list_publication.locked_until IS 'Expiry of the publication lock lease (database time).';
