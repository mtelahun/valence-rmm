-- A request to hold an application after its pinned install; deleted when the Hold is created or
-- the Environment or Operator goes. A fan-out's intent is armed once every Endpoint was asked.
CREATE TABLE software_install_holds (
    id             uuid PRIMARY KEY,
    environment_id uuid NOT NULL REFERENCES environments (id) ON DELETE CASCADE,
    endpoint_id    uuid,              -- null: the whole Environment (a fan-out)
    operator_id    uuid NOT NULL REFERENCES operators (id) ON DELETE CASCADE,
    winget_id      text NOT NULL,
    version        text NOT NULL,
    armed          boolean NOT NULL
);
-- No foreign key: a deleted intent means nothing is left to do, and SET NULL would lock the
-- other installs of the request against their outcomes.
ALTER TABLE software_installs ADD COLUMN hold_intent_id uuid;
