-- Install winget across an Environment: accepted records wait for their turn (status 8).
-- When a waiting record was sent to the Agent; null for one sent at its request.
ALTER TABLE software_installs ADD COLUMN sent_at timestamptz;
-- One waiting Software install per Endpoint.
CREATE UNIQUE INDEX software_installs_one_waiting ON software_installs (endpoint_id)
    WHERE status = 8;
