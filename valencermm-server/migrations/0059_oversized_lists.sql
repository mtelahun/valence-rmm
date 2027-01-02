-- The lists of an Endpoint whose newest report was too large, so that the stored one is old. `list`
-- is agent.v1.ListKind and `passed_limit` is operator.v1.ListLimit.
CREATE TABLE oversized_lists (
    endpoint_id  uuid        NOT NULL REFERENCES endpoints (id) ON DELETE CASCADE,
    list         smallint    NOT NULL,
    passed_limit smallint    NOT NULL,
    reported_at  timestamptz NOT NULL,
    PRIMARY KEY (endpoint_id, list)
);
