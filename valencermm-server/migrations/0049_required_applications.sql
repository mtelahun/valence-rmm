-- An Environment's Required applications, one list per package manager ('winget' for now).
CREATE TABLE environment_required_applications (
    environment_id uuid NOT NULL REFERENCES environments (id) ON DELETE CASCADE,
    package_manager text NOT NULL,
    ids text[] NOT NULL,
    PRIMARY KEY (environment_id, package_manager)
);

-- The latest check of each Required application on an Endpoint: 1 present, 2 missing, 3 unknown.
-- No row means not yet checked.
CREATE TABLE endpoint_required_applications (
    endpoint_id uuid NOT NULL REFERENCES endpoints (id) ON DELETE CASCADE,
    winget_id text NOT NULL,
    state integer NOT NULL,
    checked_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (endpoint_id, winget_id)
);
