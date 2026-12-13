-- Software installs: like update_installs, no foreign key to endpoints, so the record outlives a
-- deleted Endpoint and its hostname is copied. Kept until deleted.
CREATE TABLE software_installs (
    id                uuid PRIMARY KEY,
    endpoint_id       uuid NOT NULL,
    endpoint_hostname text NOT NULL,
    operator_username text NOT NULL,
    status            smallint NOT NULL, -- operator.v1.SoftwareInstallStatus
    created_at        timestamptz NOT NULL DEFAULT now(),
    finished_at       timestamptz,
    ids               text[] NOT NULL DEFAULT '{}',
    -- [{"winget_id": ..., "kind": common.v1.SoftwareInstallResultKind, "hresult": ..., "reboot_required": ...}]
    results           jsonb NOT NULL DEFAULT '[]'
);
CREATE INDEX software_installs_endpoint_created ON software_installs (endpoint_id, created_at DESC);
-- One running (status 1) Software install per Endpoint.
CREATE UNIQUE INDEX software_installs_one_running ON software_installs (endpoint_id)
    WHERE status = 1;
