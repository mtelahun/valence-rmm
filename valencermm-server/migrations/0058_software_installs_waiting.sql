-- Install winget across an Environment: accepted records wait for their turn (status 8).
-- When a waiting record was sent to the Agent; null for one sent at its request.
ALTER TABLE software_installs ADD COLUMN sent_at timestamptz;
-- The requesting Operator of a waiting record: access is read again when its turn comes. No
-- foreign key: the record outlives the Operator, and one that is gone has no access.
ALTER TABLE software_installs ADD COLUMN operator_id uuid;
-- One waiting Software install per Endpoint.
CREATE UNIQUE INDEX software_installs_one_waiting ON software_installs (endpoint_id)
    WHERE status = 8;
