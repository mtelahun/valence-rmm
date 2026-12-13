-- The latest Software updates winget reported for each Endpoint, replaced by every report.
CREATE TABLE software_updates (
    endpoint_id uuid NOT NULL REFERENCES endpoints (id) ON DELETE CASCADE,
    winget_id text NOT NULL,
    name text NOT NULL,
    installed text NOT NULL,
    available text NOT NULL,
    source text NOT NULL,
    PRIMARY KEY (endpoint_id, winget_id)
);

-- The state is a SoftwareUpdatesState (1 = not available, 2 = known); null = never reported.
ALTER TABLE endpoints
    ADD COLUMN software_updates_state integer,
    ADD COLUMN software_updates_collected_at timestamptz;
