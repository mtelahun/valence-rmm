-- Whether a signed-in person must agree before a Remote Shell starts.
ALTER TABLE environments ADD COLUMN prompt_remote_shell boolean NOT NULL DEFAULT false;
-- For every kind of remote control, whatever the Environment's settings.
ALTER TABLE endpoints ADD COLUMN always_prompt boolean NOT NULL DEFAULT false;
