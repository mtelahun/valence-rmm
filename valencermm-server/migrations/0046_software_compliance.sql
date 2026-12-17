-- Software updates count toward Compliance: update_policies.software_behind_days is the days a
-- non-held Software update may stay pending before the Endpoint is Behind (0 = off), and
-- software_updates.first_seen_at starts that clock (rows present now count from the upgrade).
ALTER TABLE update_policies ADD COLUMN software_behind_days integer NOT NULL DEFAULT 0;
ALTER TABLE software_updates ADD COLUMN first_seen_at timestamptz NOT NULL DEFAULT now();

-- Application removed Alerts (kind 8): an automatic Software install left an application REMOVED.
-- One per Endpoint and application (the winget id is alerts.detail); software_install_id is the
-- install. Notification kinds 16 (application removed) and 17 (application back).
ALTER TABLE alerts DROP CONSTRAINT alerts_kind_check;
ALTER TABLE alerts ADD CONSTRAINT alerts_kind_check CHECK (kind BETWEEN 1 AND 8);
ALTER TABLE alerts ADD COLUMN software_install_id uuid;
-- Set when the Agent's outcome is stored, so the job never reads Agent-sized lists: removed_ids are
-- the (at most 50) requested, unheld, valid ids the install left REMOVED; reinstalled_ids are the
-- ids it left installed that an open Alert or a recent install's removed_ids names. Installs that
-- finished before the upgrade have neither, so they open and resolve nothing.
ALTER TABLE software_installs
    ADD COLUMN removed_ids text[] NOT NULL DEFAULT '{}',
    ADD COLUMN reinstalled_ids text[] NOT NULL DEFAULT '{}';
DROP INDEX alerts_one_open_per_endpoint_kind;
CREATE UNIQUE INDEX alerts_one_open_per_endpoint_kind ON alerts (endpoint_id, kind)
    WHERE resolved_at IS NULL AND kind NOT IN (7, 8);
CREATE INDEX alerts_application_install ON alerts (software_install_id, detail) WHERE kind = 8;
CREATE UNIQUE INDEX alerts_one_open_per_endpoint_application ON alerts (endpoint_id, detail)
    WHERE resolved_at IS NULL AND kind = 8;
