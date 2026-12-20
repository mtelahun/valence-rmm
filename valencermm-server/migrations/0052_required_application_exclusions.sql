-- An Endpoint's Required applications excluded from the window install, per package manager
-- ('winget' for now). Ids may name an application that is not on the Environment's list.
CREATE TABLE endpoint_required_application_exclusions (
    endpoint_id     uuid NOT NULL REFERENCES endpoints (id) ON DELETE CASCADE,
    package_manager text NOT NULL,
    ids             text[] NOT NULL,
    PRIMARY KEY (endpoint_id, package_manager)
);
