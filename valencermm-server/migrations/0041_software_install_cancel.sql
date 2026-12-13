-- Who asked to cancel a Software install, and when. Both set together, only while it is running.
ALTER TABLE software_installs
    ADD COLUMN cancelled_by text,
    ADD COLUMN cancelled_at timestamptz;
